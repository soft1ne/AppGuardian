<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRouter } from 'vue-router';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import SeverityLabel from '../components/SeverityLabel.vue';
import { useActionText } from '../services/actions';
import { api, newIdempotencyKey, type MaintenanceActionDetail } from '../services/api';
import { correctionState, dateTime, day } from '../services/format';
import { useLabels } from '../services/labels';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const labels = useLabels();
const text = useActionText();
const action = ref<MaintenanceActionDetail | null>(null);
const error = ref<unknown>(null);
async function load(): Promise<void> {
  error.value = null;
  try { action.value = await api.action(props.org, props.id); } catch (e) { error.value = e; }
}
onMounted(load);

const session = useSession();
const router = useRouter();
const busy = ref<string | null>(null);
const failed = ref<unknown>(null);
// Une correction en cours ou en attente d'une personne occupe le dépôt ; terminée ou bloquée, elle laisse la place.
const FREE = ['blocked', 'rejected', 'stale', 'closed', 'cancelled', 'deployed'];
type Repository = MaintenanceActionDetail['repositories'][number];
const canPrepare = (r: Repository): boolean => action.value?.status === 'open' && action.value.eligibility === 'eligible' && session.can('prepareRemediations') && (r.remediation === null || FREE.includes(r.remediation.status));
async function prepare(r: Repository): Promise<void> {
  busy.value = r.resource_id;
  failed.value = null;
  try {
    const made = await api.prepareRemediation(props.org, props.id, r.resource_id, newIdempotencyKey());
    await router.push({ name: 'correction', params: { org: props.org, id: made.id } });
  } catch (e) { failed.value = e; } finally { busy.value = null; }
}
</script>

<template>
  <ErrorBanner :error="error" :retry="load" />
  <template v-if="action">
    <router-link :to="{ name: 'application', params: { org, id: action.application_id } }">{{ t('plan.back') }} : {{ action.application_name }}</router-link>
    <h1 class="q-mt-sm">{{ text.title(action) }}</h1>
    <p>{{ text.advice(action) }}</p>
    <dl class="facts">
      <dt>{{ t('common.status') }}</dt><dd>{{ action.status === 'done' ? t('plan.completedOn', { date: dateTime(action.completed_at) }) : t(`plan.${action.horizon}`) }} · {{ t('plan.priority', { n: action.priority }) }}</dd>
      <dt>{{ t('plan.gravity') }}</dt><dd><SeverityLabel :severity="action.severity" /></dd>
      <dt>{{ t('plan.rules') }}</dt><dd><div v-for="r in action.rules" :key="r">{{ labels.rule(r) }} <span class="mono text-grey-8">{{ r }}</span></div></dd>
      <template v-if="action.target?.from.length"><dt>{{ t('plan.from') }}</dt><dd class="mono">{{ action.target.from.join(', ') }}</dd></template>
      <template v-if="action.target?.to"><dt>{{ t('plan.to') }}</dt><dd><span class="mono">{{ action.target.to }}</span><div v-if="!action.target.complete">{{ t('plan.incomplete') }}</div><div v-if="action.target.major">{{ t('plan.major') }}</div></dd></template>
      <template v-if="action.due_at"><dt>{{ t('plan.until') }}</dt><dd>{{ day(action.due_at) }}</dd></template>
      <template v-if="action.places.length"><dt>{{ t('plan.where') }}</dt><dd><div v-for="(p, i) in action.places" :key="i">{{ text.place(p) }}<span v-if="p.evidence"> · {{ t(`evidenceState.${p.evidence}`) }}</span></div></dd></template>
      <template v-if="action.limits.length"><dt>{{ t('plan.limits') }}</dt><dd><div v-for="l in action.limits" :key="l">{{ labels.limit(l) }}</div></dd></template>
      <dt>{{ t('plan.firstSeen') }}</dt><dd>{{ dateTime(action.first_seen_at) }}</dd>
      <dt>{{ t('plan.eligibility') }}</dt><dd data-testid="eligibility">{{ t(`eligibility.${action.eligibility}`) }}</dd>
    </dl>
    <template v-if="action.repositories.length">
      <h2>{{ t('correction.sectionTitle') }}</h2>
      <p>{{ t('correction.sectionHelp') }}</p>
      <ErrorBanner :error="failed" />
      <q-list bordered separator class="bg-white" data-testid="repositories">
        <q-item v-for="r in action.repositories" :key="r.resource_id">
          <q-item-section><q-item-label>{{ r.name }}</q-item-label><q-item-label v-if="r.remediation" caption><StatusChip :status="correctionState(r.remediation.status)" :label="t(`correctionStatus.${r.remediation.status}`)" /></q-item-label></q-item-section>
          <q-item-section side>
<div class="row q-gutter-sm">
            <q-btn v-if="r.remediation" flat no-caps color="primary" :to="{ name: 'correction', params: { org, id: r.remediation.id } }" :label="t('correction.see')" />
            <q-btn v-if="canPrepare(r)" unelevated no-caps color="primary" :loading="busy === r.resource_id" :label="t('correction.prepare')" @click="prepare(r)" />
          </div>
</q-item-section>
        </q-item>
      </q-list>
    </template>
    <template v-if="action.problems.length">
      <h2>{{ t('plan.problemsTitle') }}</h2>
      <q-markup-table flat bordered data-testid="problems">
        <thead><tr><th class="text-left">{{ t('plan.gravity') }}</th><th class="text-left">{{ t('plan.advisory') }}</th><th class="text-left">{{ t('plan.fixedIn') }}</th><th class="text-left">{{ t('plan.where') }}</th></tr></thead>
        <tbody>
          <tr v-for="p in action.problems" :key="p.advisory">
            <td><SeverityLabel :severity="p.severity" /></td>
            <td><router-link v-if="p.finding_id" :to="{ name: 'finding', params: { org, id: p.finding_id } }">{{ p.advisory }}</router-link><span v-else>{{ p.advisory }}</span><div class="text-caption">{{ p.title }}</div></td>
            <td><span v-if="p.fixed_versions.length" class="mono">{{ p.fixed_versions.join(', ') }}</span><template v-else>{{ t('findings.noFix') }}</template></td><td>{{ p.places.join(', ') }}</td>
          </tr>
        </tbody>
      </q-markup-table>
      <p v-if="action.problems_truncated">{{ t('plan.truncated') }}</p>
    </template>
  </template>
</template>
