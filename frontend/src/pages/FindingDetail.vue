<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import SeverityLabel from '../components/SeverityLabel.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, type Finding } from '../services/api';
import { dateTime } from '../services/format';
import { useLabels } from '../services/labels';
import { usePagedList } from '../services/list';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const labels = useLabels();
const finding = ref<Finding | null>(null);
const error = ref<unknown>(null);
const history = usePagedList((cursor) => api.observations(props.org, props.id, cursor));
async function load(): Promise<void> {
  error.value = null;
  try { [finding.value] = await Promise.all([api.finding(props.org, props.id), history.reload()]); } catch (e) { error.value = e; }
}
onMounted(load);
</script>

<template>
  <ErrorBanner :error="error ?? history.error.value" :retry="load" />
  <template v-if="finding">
    <h1>{{ finding.rule_id }}</h1>
    <p v-if="finding.title">{{ finding.title }}</p>
    <q-banner v-if="finding.class === 'secret'" class="bg-amber-1 q-mb-md" rounded data-testid="secret-notice">{{ finding.status === 'resolved' ? t('findings.secretResolved') : t('findings.secretValue') }}</q-banner>
    <q-banner v-if="finding.status === 'open' && finding.last_state === 'unknown'" class="bg-amber-1 q-mb-md" rounded data-testid="last-unknown">{{ t('findings.lastUnknown') }} {{ labels.reason(finding.last_reason) }}.</q-banner>
    <dl class="facts">
      <dt>{{ t('common.status') }}</dt><dd data-testid="finding-status"><StatusChip :status="finding.status" :label="t(`findingStatus.${finding.status}`)" /></dd>
      <dt>{{ t('findings.severity') }}</dt><dd><SeverityLabel :severity="finding.severity" /></dd>
      <template v-if="finding.component"><dt>{{ t('findings.component') }}</dt><dd>{{ finding.component.name }} <span class="mono">{{ finding.component.version }}</span> ({{ finding.component.ecosystem }})</dd></template>
      <template v-if="finding.class === 'cve'"><dt>{{ t('findings.fixed') }}</dt><dd class="mono">{{ finding.fixed_versions.join(', ') || t('findings.noFix') }}</dd></template>
      <template v-if="finding.aliases.length"><dt>{{ t('findings.aliases') }}</dt><dd class="mono">{{ finding.aliases.join(', ') }}</dd></template>
      <dt>{{ t('findings.location') }}</dt><dd class="mono">{{ finding.location }}{{ finding.line ? `:${finding.line}` : '' }}</dd>
      <dt>{{ t('findings.application') }}</dt><dd><router-link :to="{ name: 'application', params: { org, id: finding.application_id } }">{{ finding.application_name }}</router-link></dd>
      <dt>{{ t('findings.repository') }}</dt><dd>{{ finding.resource_name }} <span class="mono">{{ finding.source_ref }}</span></dd>
      <dt>{{ t('findings.firstSeen') }}</dt><dd>{{ dateTime(finding.first_seen_at) }}</dd>
      <dt>{{ t('findings.lastSeen') }}</dt><dd>{{ dateTime(finding.last_seen_at) }}</dd>
      <template v-if="finding.resolved_at"><dt>{{ t('findings.resolvedAt') }}</dt><dd>{{ dateTime(finding.resolved_at) }}</dd></template>
    </dl>
    <h2>{{ t('findings.history') }}</h2>
    <q-markup-table v-if="history.items.value.length" flat bordered data-testid="observations">
      <thead><tr><th class="text-left">{{ t('findings.conclusion') }}</th><th class="text-left">{{ t('scans.title') }}</th><th class="text-left">{{ t('scans.commit') }}</th><th class="text-left">{{ t('scans.scanner') }}</th><th class="text-left">{{ t('findings.knowledge') }}</th></tr></thead>
      <tbody>
        <tr v-for="o in history.items.value" :key="o.id">
          <td><StatusChip :status="o.state" :label="t(`observation.${o.state}`)" /><div v-if="o.reason" class="text-caption">{{ labels.reason(o.reason) }}</div></td>
          <td><router-link :to="{ name: 'scan', params: { org, id: o.scan_id } }">{{ dateTime(o.observed_at) }}</router-link></td>
          <td class="mono">{{ o.commit.slice(0, 12) }}</td><td>{{ o.scanner }} <span class="mono">{{ o.scanner_version }}</span></td><td>{{ dateTime(o.knowledge_updated_at) }}</td>
        </tr>
      </tbody>
    </q-markup-table>
    <q-btn v-if="history.cursor.value" flat no-caps :label="t('common.more')" @click="history.more" />
  </template>
</template>
