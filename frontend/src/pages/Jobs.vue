<script setup lang="ts">
import { onMounted, ref, watch } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRoute, useRouter } from 'vue-router';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, type Job } from '../services/api';
import { dateTime } from '../services/format';
import { usePagedList } from '../services/list';

const props = defineProps<{ org: string }>();
const { t } = useI18n();
const route = useRoute();
const router = useRouter();
const STATUSES: Job['status'][] = ['pending', 'leased', 'running', 'retry_wait', 'succeeded', 'failed', 'cancelled'];
const status = ref(STATUSES.find((s) => s === route.query.status) ?? null);
const list = usePagedList<Job>((cursor) => api.jobs(props.org, { cursor, status: status.value }));
watch(status, (value) => { void router.replace({ query: value ? { status: value } : {} }); void list.reload(); });
onMounted(list.reload);
</script>

<template>
  <h1>{{ t('jobs.title') }}</h1>
  <p class="text-grey-8">{{ t('jobs.notCompliance') }}</p>
  <q-select v-model="status" outlined dense emit-value map-options class="bg-white q-mb-md" style="max-width: 280px" :label="t('common.status')" :options="[{ value: null, label: t('jobs.all') }, ...STATUSES.map((value) => ({ value, label: t(`jobStatus.${value}`) }))]" />
  <ErrorBanner :error="list.error.value" :retry="list.reload" />
  <p v-if="!list.loading.value && !list.error.value && list.items.value.length === 0">{{ t('jobs.empty') }}</p>
  <q-markup-table v-else-if="list.items.value.length" flat bordered>
    <thead><tr><th class="text-left">{{ t('jobs.type') }}</th><th class="text-left">{{ t('common.status') }}</th><th class="text-right">{{ t('jobs.executions') }}</th><th class="text-left">{{ t('jobs.created') }}</th></tr></thead>
    <tbody>
      <tr v-for="j in list.items.value" :key="j.id">
        <td><router-link :to="{ name: 'job', params: { org, id: j.id } }" class="mono">{{ j.type }}</router-link></td>
        <td><StatusChip :status="j.status" :label="t(`jobStatus.${j.status}`)" /></td>
        <td class="text-right">{{ j.attempts_count }} / {{ j.max_attempts }}</td><td>{{ dateTime(j.created_at) }}</td>
      </tr>
    </tbody>
  </q-markup-table>
  <q-btn v-if="list.cursor.value" flat no-caps :loading="list.loading.value" :label="t('common.more')" @click="list.more" />
</template>
