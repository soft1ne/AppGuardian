<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import SeverityLabel from '../components/SeverityLabel.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, type Overview } from '../services/api';
import { bytes } from '../services/format';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string }>();
const { t } = useI18n();
const session = useSession();
const overview = ref<Overview | null>(null);
const error = ref<unknown>(null);
async function load(): Promise<void> {
  error.value = null;
  try { overview.value = await api.overview(props.org); } catch (e) { error.value = e; }
}
onMounted(load);
const STATES = ['error', 'stale', 'partial', 'not_evaluated', 'complete'] as const;
const SEVERITIES = ['critical', 'high', 'unknown', 'medium', 'low'] as const;
</script>

<template>
  <h1>{{ t('overview.title') }}</h1>
  <ErrorBanner :error="error" :retry="load" />
  <template v-if="overview">
    <q-banner class="bg-white q-mb-md" bordered rounded data-testid="assessment">
      <template #avatar><q-icon name="help_outline" color="grey-8" /></template>
      <strong>{{ t('overview.assessmentTitle') }}</strong><br>{{ t('overview.assessment') }}
    </q-banner>
    <h2>{{ t('overview.sources') }}</h2>
    <q-list bordered separator class="bg-white" data-testid="sources">
      <template v-for="state in STATES" :key="state"><q-item v-if="overview.sources[state]"><q-item-section><StatusChip :status="state" :label="t(`assessment.${state}`)" /></q-item-section><q-item-section side>{{ overview.sources[state] }}</q-item-section></q-item></template>
    </q-list>
    <h2>{{ t('overview.findings') }}</h2>
    <p v-if="!Object.keys(overview.findings.cve).length && !overview.findings.secret">{{ t('overview.noFinding') }}</p>
    <q-list v-else bordered separator class="bg-white" data-testid="open-findings">
      <template v-for="severity in SEVERITIES" :key="severity"><q-item v-if="overview.findings.cve[severity]" clickable :to="{ name: 'findings', params: { org }, query: { class: 'cve', severity } }"><q-item-section><SeverityLabel :severity="severity" /></q-item-section><q-item-section side>{{ overview.findings.cve[severity] }}</q-item-section></q-item></template>
      <q-item v-if="overview.findings.secret" clickable :to="{ name: 'findings', params: { org }, query: { class: 'secret' } }"><q-item-section>{{ t('overview.secrets') }}</q-item-section><q-item-section side>{{ overview.findings.secret }}</q-item-section></q-item>
    </q-list>
    <h2>{{ t('overview.infrastructure') }}</h2>
    <q-list bordered separator class="bg-white">
      <q-item clickable :to="{ name: 'applications', params: { org } }"><q-item-section>{{ t('overview.applications') }}</q-item-section><q-item-section side>{{ overview.applications }}</q-item-section></q-item>
      <q-item><q-item-section>{{ t('overview.environments') }}</q-item-section><q-item-section side>{{ overview.environments }}</q-item-section></q-item>
      <template v-for="state in (['online', 'offline'] as const)" :key="state">
        <q-item :clickable="session.can('readInfrastructure')" :to="session.can('readInfrastructure') ? { name: 'agents', params: { org } } : undefined">
          <q-item-section>{{ t(`overview.${state}`) }}</q-item-section><q-item-section side>{{ overview.agents[state] }}</q-item-section>
        </q-item>
      </template>
      <q-item><q-item-section>{{ t('overview.storage') }}</q-item-section><q-item-section side>{{ t('overview.storageUse', { used: bytes(overview.storage.used_bytes), quota: bytes(overview.storage.quota_bytes) }) }}</q-item-section></q-item>
    </q-list>
    <h2>{{ t('overview.jobs') }}</h2>
    <p v-if="Object.keys(overview.jobs).length === 0">{{ t('overview.noJobs') }}</p>
    <q-list v-else bordered separator class="bg-white">
      <q-item v-for="(count, status) in overview.jobs" :key="status" clickable :to="{ name: 'jobs', params: { org }, query: { status } }">
        <q-item-section>{{ t(`jobStatus.${status}`) }}</q-item-section><q-item-section side>{{ count }}</q-item-section>
      </q-item>
    </q-list>
  </template>
</template>
