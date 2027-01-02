<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, type JobDetail } from '../services/api';
import { dateTime } from '../services/format';
import { useLabels } from '../services/labels';
import { usePolling } from '../services/poll';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const labels = useLabels();
const session = useSession();
const job = ref<JobDetail | null>(null);
const error = ref<unknown>(null);
const terminal = computed(() => job.value !== null && ['succeeded', 'failed', 'cancelled'].includes(job.value.status));
async function load(): Promise<void> {
  try { job.value = await api.job(props.org, props.id); error.value = null; } catch (e) { error.value = e; }
}
const polling = usePolling(async () => { await load(); return !terminal.value; });
onMounted(async () => { await load(); if (!terminal.value) polling.start(); });

const dialog = ref(false);
const reason = ref('');
const busy = ref(false);
async function cancel(): Promise<void> {
  busy.value = true;
  try { await api.cancelJob(props.org, props.id, reason.value); dialog.value = false; await load(); } catch (e) { error.value = e; dialog.value = false; } finally { busy.value = false; }
}
</script>

<template>
  <ErrorBanner :error="error" :retry="load" />
  <template v-if="job">
    <div class="row items-center justify-between">
      <h1>{{ t('jobs.detail') }} <span class="mono">{{ job.type }}</span></h1>
      <q-btn v-if="!terminal && !job.cancellation_requested_at && session.can('runScans')" outline no-caps color="negative" :label="t('jobs.cancel')" @click="reason = ''; dialog = true" />
    </div>
    <q-banner v-if="job.cancellation_requested_at && !terminal" class="bg-amber-1 q-mb-md" rounded>{{ t('jobs.cancelRequested') }}</q-banner>
    <dl class="facts">
      <dt>{{ t('common.status') }}</dt><dd data-testid="job-status"><StatusChip :status="job.status" :label="t(`jobStatus.${job.status}`)" /></dd>
      <dt>{{ t('jobs.executions') }}</dt><dd>{{ job.attempts_count }} / {{ job.max_attempts }}</dd>
      <dt>{{ t('jobs.deliveries') }}</dt><dd>{{ job.lease_generation }} / {{ job.max_deliveries }}</dd>
      <dt>{{ t('jobs.created') }}</dt><dd>{{ dateTime(job.created_at) }}</dd>
      <template v-if="job.status === 'retry_wait'"><dt>{{ t('jobs.nextTry') }}</dt><dd>{{ dateTime(job.available_at) }}</dd></template>
      <dt>{{ t('jobs.completed') }}</dt><dd>{{ dateTime(job.completed_at) }}</dd>
    </dl>
    <h2>{{ t('jobs.deliveries') }}</h2>
    <p v-if="job.attempts.length === 0">{{ t('jobs.noAttempt') }}</p>
    <q-markup-table v-else flat bordered data-testid="attempts">
      <thead><tr><th class="text-right">{{ t('jobs.generation') }}</th><th class="text-left">{{ t('jobs.agent') }}</th><th class="text-left">{{ t('common.status') }}</th><th class="text-left">{{ t('jobs.claimed') }}</th><th class="text-left">{{ t('jobs.finished') }}</th><th class="text-left">{{ t('jobs.error') }}</th></tr></thead>
      <tbody>
        <tr v-for="a in job.attempts" :key="a.id">
          <td class="text-right">{{ a.generation }}</td><td>{{ a.agent_name }}</td><td><StatusChip :status="a.status" :label="t(`jobStatus.${a.status}`)" /></td>
          <td>{{ dateTime(a.claimed_at) }}</td><td>{{ a.finished_at ? dateTime(a.finished_at) : `${t('jobs.lease')} ${dateTime(a.lease_expires_at)}` }}</td>
          <td><template v-if="a.error_code">{{ labels.error(a.error_code) }}<div v-if="a.error_detail" class="text-caption">{{ a.error_detail }}</div></template></td>
        </tr>
      </tbody>
    </q-markup-table>
  </template>
  <q-dialog v-model="dialog">
    <q-card style="width: 420px">
<q-form @submit="cancel">
      <q-card-section class="text-h6">{{ t('jobs.cancel') }}</q-card-section>
      <q-card-section><p>{{ t('jobs.cancelConfirm') }}</p><q-input v-model="reason" outlined maxlength="500" :label="t('common.reason')" :rules="[(v: string) => v.trim().length >= 3 || t('common.required')]" /></q-card-section>
      <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.close')" /><q-btn unelevated no-caps color="negative" type="submit" :loading="busy" :label="t('common.confirm')" /></q-card-actions>
    </q-form>
</q-card>
  </q-dialog>
</template>
