<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, type ScanDetail } from '../services/api';
import { bytes, dateTime } from '../services/format';
import { useLabels } from '../services/labels';
import { usePolling } from '../services/poll';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const labels = useLabels();
const session = useSession();
const scan = ref<ScanDetail | null>(null);
const error = ref<unknown>(null);
async function load(): Promise<void> {
  try { scan.value = await api.scan(props.org, props.id); error.value = null; } catch (e) { error.value = e; }
}
const pending = (): boolean => scan.value?.status === 'pending';
const polling = usePolling(async () => { await load(); return pending(); });
onMounted(async () => { await load(); if (pending()) polling.start(); });
/** Un zéro n'a de sens que si l'outil a abouti. */
function measured(tool: string, count: number): string {
  const status = scan.value?.scanners.find((s) => s.name === tool)?.status;
  if (status === 'complete') return String(count);
  return status === 'partial' ? t('scans.partialCount', { count }) : t('scannerStatus.unsupported');
}
const COUNTS = ['new', 'resolved', 'unknown'] as const;
</script>

<template>
  <ErrorBanner :error="error" :retry="load" />
  <template v-if="scan">
    <h1>{{ t('scans.title') }} <router-link :to="{ name: 'application', params: { org, id: scan.application_id } }">{{ scan.resource_name }}</router-link></h1>
    <!-- Trois questions distinctes, jamais résumées en un seul état. -->
    <div class="row q-col-gutter-md q-mb-md">
      <div class="col-12 col-sm-4"><q-card flat bordered data-testid="axis-job"><q-card-section><strong>{{ t('scans.job') }}</strong><div><StatusChip :status="scan.job_status" :label="t(`jobStatus.${scan.job_status}`)" /></div><div class="text-caption text-grey-8">{{ t('scans.jobHelp') }}</div><router-link :to="{ name: 'job', params: { org, id: scan.job_id } }">{{ t('jobs.detail') }}</router-link></q-card-section></q-card></div>
      <div class="col-12 col-sm-4"><q-card flat bordered data-testid="axis-coverage"><q-card-section><strong>{{ t('scans.coverage') }}</strong><div><StatusChip :status="scan.completeness ?? 'none'" :label="t(`completeness.${scan.completeness ?? 'none'}`)" /></div><div class="text-caption text-grey-8">{{ t('scans.coverageHelp') }}</div></q-card-section></q-card></div>
      <div class="col-12 col-sm-4"><q-card flat bordered data-testid="axis-compliance"><q-card-section><strong>{{ t('applications.compliance') }}</strong><div><StatusChip :status="scan.compliance" :label="t(`compliance.${scan.compliance}`)" /></div><div class="text-caption text-grey-8">{{ t('scans.complianceHelp') }}</div></q-card-section></q-card></div>
    </div>
    <q-banner v-if="scan.status === 'pending'" class="bg-white q-mb-md" bordered rounded>{{ t('scans.waiting') }}</q-banner>
    <q-banner v-else-if="scan.status !== 'ingested'" class="bg-red-1 q-mb-md" rounded data-testid="no-result"><strong>{{ t(`scanStatus.${scan.status}`) }}<template v-if="scan.error_code"> : {{ labels.error(scan.error_code) }}</template></strong><br>{{ t('scans.noResult') }}</q-banner>
    <dl class="facts">
      <dt>{{ t('scans.requestedRef') }}</dt><dd class="mono">{{ scan.requested_ref }}</dd>
      <dt>{{ t('scans.commit') }}</dt><dd class="mono" data-testid="commit">{{ scan.commit ?? t('common.none') }}</dd>
      <dt>{{ t('common.createdAt') }}</dt><dd>{{ dateTime(scan.created_at) }}</dd>
    </dl>
    <template v-if="scan.status === 'ingested'">
      <h2>{{ t('scans.limits') }}</h2>
      <ul v-if="scan.warnings.length" data-testid="limits"><li v-for="w in scan.warnings" :key="w">{{ labels.warning(w) }}</li></ul>
      <p v-else>{{ t('scans.noLimit') }}</p>
      <h2>{{ t('scans.scanners') }}</h2>
      <q-markup-table flat bordered data-testid="scanners">
        <thead><tr><th class="text-left">{{ t('scans.scanner') }}</th><th class="text-left">{{ t('common.status') }}</th><th class="text-left">{{ t('scans.covered') }}</th><th class="text-left">{{ t('scans.uncovered') }}</th><th class="text-left">{{ t('scans.knowledge') }}</th></tr></thead>
        <tbody>
          <tr v-for="s in scan.scanners" :key="s.name">
            <td>{{ t(`scanner.${s.name}`) }}<div v-if="s.status !== 'unsupported'" class="mono">{{ s.version }}</div></td>
            <td><StatusChip :status="s.status" :label="t(`scannerStatus.${s.status}`)" /><div v-if="s.error_code" class="text-caption">{{ labels.error(s.error_code) }}</div><div v-if="s.name === 'gitleaks' && s.status !== 'error'" class="text-caption" data-testid="secrets-scope">{{ t('scans.secretsScope') }}</div></td>
            <td>{{ (s.status !== 'error' && s.ecosystems.join(', ')) || t('common.none') }}</td><td>{{ s.unsupported.join(', ') || t('common.none') }}</td>
            <td>{{ dateTime(s.knowledge_updated_at) }}<div v-if="s.stale"><StatusChip status="stale" :label="t('assessment.stale')" /></div></td>
          </tr>
        </tbody>
      </q-markup-table>
      <h2>{{ t('scans.results') }}</h2>
      <dl class="facts" data-testid="counts">
        <dt>{{ t('applications.dependencies') }}</dt><dd>{{ measured('syft', scan.counts.libraries) }}</dd>
        <dt>{{ t('applications.platforms') }}</dt><dd>{{ scan.counts.platforms }}</dd>
        <dt>{{ t('findingClass.cve') }}</dt><dd>{{ measured('trivy', scan.counts.cve) }}</dd>
        <dt>{{ t('findingClass.secret') }}</dt><dd>{{ measured('gitleaks', scan.counts.secret) }}</dd>
        <template v-for="c in COUNTS" :key="c"><dt>{{ t(`scans.${c}`) }}</dt><dd>{{ scan.counts[c] }}</dd></template>
      </dl>
      <h2>{{ t('scans.evidence') }}</h2>
      <q-list bordered separator class="bg-white">
        <q-item v-for="a in scan.artifacts" :key="a.id">
          <q-item-section><q-item-label>{{ t(`artifactKind.${a.kind}`) }} · {{ bytes(a.size_bytes) }}</q-item-label><q-item-label caption class="mono">SHA-256 {{ a.sha256 }}</q-item-label></q-item-section>
          <q-item-section side><template v-if="!a.available">{{ t('scans.unavailable') }}</template><q-btn v-else-if="session.can('readRawEvidence')" flat no-caps color="primary" :label="t('scans.download')" :href="api.artifactUrl(org, a.id)" /></q-item-section>
        </q-item>
      </q-list>
    </template>
  </template>
</template>
