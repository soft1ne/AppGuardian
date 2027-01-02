<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useQuasar } from 'quasar';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import SeverityLabel from '../components/SeverityLabel.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, type Notification, type NotificationPreference, type Pool, type Watch } from '../services/api';
import { dateTime, day } from '../services/format';
import { useLabels } from '../services/labels';
import { usePagedList } from '../services/list';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string }>();
const { t } = useI18n();
const quasar = useQuasar();
const labels = useLabels();
const session = useSession();
const pending = ref(true);
const list = usePagedList((cursor) => api.notifications(props.org, { cursor, pending: pending.value ? 'true' : null }));
const watch = ref<Watch | null>(null);
const preference = ref<NotificationPreference | null>(null);
const pools = ref<Pool[]>([]);
const error = ref<unknown>(null);
const busy = ref<string | null>(null);
async function load(): Promise<void> {
  error.value = null;
  try {
    [watch.value, preference.value, { data: pools.value }] = await Promise.all([api.watch(props.org), api.preference(props.org), session.can('manageInfrastructure') ? api.pools(props.org) : Promise.resolve({ data: [] as Pool[] }), list.reload()]);
  } catch (e) { error.value = e; }
}
onMounted(load);
async function run(id: string, work: () => Promise<unknown>): Promise<void> {
  busy.value = id;
  error.value = null;
  try { await work(); } catch (e) { error.value = e; } finally { busy.value = null; }
}
const acknowledge = (n: Notification) => run(n.id, async () => { await api.acknowledge(props.org, n.id); await list.reload(); });
const allow = (id: string) => run(id, async () => {
  const pool = pools.value.find((p) => p.id === id);
  if (pool) await api.updatePool(props.org, id, [...pool.allowed_job_types, 'sbom.rescan']);
  await load();
});
const save = () => run('preference', async () => {
  if (!preference.value) return;
  preference.value = await api.setPreference(props.org, { email_enabled: preference.value.email_enabled, minimum_severity: preference.value.minimum_severity });
  quasar.notify({ message: t('alerts.saved'), color: 'positive' });
});
/** Valeurs d'affichage : lues une par une, un champ inattendu est ignoré. */
const details = (n: Notification): string[] => {
  const d = n.data as { title?: unknown; production?: unknown; fixable?: unknown; eol_at?: unknown; reasons?: unknown; packages?: unknown };
  return [typeof d.title === 'string' ? d.title : '', Array.isArray(d.packages) ? d.packages.join(', ') : '', d.production === true ? t('alerts.production') : '', d.fixable === true ? t('alerts.fixable') : '', typeof d.eol_at === 'string' ? t('alerts.eol', { date: day(d.eol_at) }) : '', ...(Array.isArray(d.reasons) ? d.reasons.map((r) => labels.rule(String(r))) : [])].filter(Boolean);
};
const title = (n: Notification): string => {
  const count = Number((n.data as { count?: unknown }).count ?? 0);
  return n.kind === 'vulnerability_summary' ? t(n.data.first === false ? 'alerts.vulnerability_summary_new' : 'alerts.vulnerability_summary', { n: count }, count) : n.kind === 'watch' ? t('alerts.watch') : `${t(`alerts.${n.kind}`)} : ${n.subject}`;
};
const filters = reactive([{ value: true, label: t('alerts.pending') }, { value: false, label: t('alerts.all') }]);
const poolState = computed(() => (watch.value?.pools ?? []).map((p) => ({ ...p, tone: p.stale || !p.knowledge_updated_at ? 'stale' : p.recalculation })));
</script>

<template>
  <h1>{{ t('alerts.title') }}</h1>
  <ErrorBanner :error="error ?? list.error.value" :retry="load" />
  <q-btn-toggle v-model="pending" no-caps unelevated toggle-color="primary" class="q-mb-sm" :options="filters" @update:model-value="list.reload" />
  <p class="text-grey-8">{{ t('alerts.acknowledgeHelp') }}</p>
  <p v-if="!list.loading.value && !list.error.value && !list.items.value.length">{{ t('alerts.empty') }}</p>
  <q-list v-else bordered separator class="bg-white" data-testid="alerts">
    <q-item v-for="n in list.items.value" :key="n.id">
      <q-item-section>
        <q-item-label><strong>{{ title(n) }}</strong></q-item-label>
        <q-item-label v-if="n.application_id"><router-link :to="{ name: 'application', params: { org, id: n.application_id } }">{{ n.application_name }}</router-link></q-item-label>
        <q-item-label v-for="(line, i) in details(n)" :key="i" caption>{{ line }}</q-item-label>
        <q-item-label caption>{{ dateTime(n.created_at) }}<template v-if="n.closed_at"> · {{ t('alerts.closed', { date: dateTime(n.closed_at) }) }}</template></q-item-label>
      </q-item-section>
      <q-item-section side top>
<SeverityLabel :severity="n.severity" />
        <span v-if="n.acknowledged_at" class="text-caption">{{ t('alerts.acknowledged', { date: dateTime(n.acknowledged_at) }) }}</span>
        <q-btn v-else-if="n.status === 'open' && session.can('acknowledgeAlerts')" flat dense no-caps color="primary" :loading="busy === n.id" :label="t('alerts.acknowledge')" @click="acknowledge(n)" />
      </q-item-section>
    </q-item>
  </q-list>
  <q-btn v-if="list.cursor.value" flat no-caps :label="t('common.more')" @click="list.more" />

  <template v-if="watch">
    <h2>{{ t('alerts.watchTitle') }}</h2>
    <p class="text-grey-8">{{ t('alerts.watchHelp') }} {{ watch.scan_interval_hours ? t('alerts.interval', { n: watch.scan_interval_hours }) : t('alerts.noInterval') }}</p>
    <q-list bordered separator class="bg-white" data-testid="watch">
      <q-item>
<q-item-section>{{ t('alerts.catalogue') }}</q-item-section><q-item-section>
        <template v-if="watch.catalogue"><StatusChip :status="watch.catalogue.stale ? 'stale' : 'ready'" :label="watch.catalogue.stale ? t('alerts.stale') : t('alerts.catalogueAt', { date: dateTime(watch.catalogue.catalogue_updated_at) })" /><span class="mono">{{ watch.catalogue.bundle_id }}</span></template>
        <StatusChip v-else status="unknown" :label="t('alerts.catalogueMissing')" />
</q-item-section>
</q-item>
      <q-item v-for="p in poolState" :key="p.pool_id">
<q-item-section>{{ p.pool_name }}<q-item-label caption>{{ t('alerts.agentsOnline', { n: p.agents_online }, p.agents_online) }}</q-item-label></q-item-section>
        <q-item-section><StatusChip :status="p.tone" :label="p.recalculation === 'ready' && p.stale ? t('alerts.stale') : t(`recalculation.${p.recalculation}`)" /><span class="text-caption">{{ p.knowledge_updated_at ? t('alerts.knowledgeAt', { date: dateTime(p.knowledge_updated_at) }) : t('alerts.knowledgeMissing') }}</span></q-item-section>
        <q-item-section v-if="p.recalculation === 'not_allowed' && session.can('manageInfrastructure')" side><q-btn outline no-caps color="primary" :loading="busy === p.pool_id" :label="t('alerts.allow')" @click="allow(p.pool_id)" /></q-item-section>
</q-item>
      <q-item v-if="!watch.pools.length"><q-item-section><StatusChip status="unknown" :label="t('alerts.noPool')" /></q-item-section></q-item>
    </q-list>
  </template>

  <template v-if="preference">
    <h2>{{ t('alerts.email') }}</h2>
    <p v-if="!preference.email_available">{{ t('alerts.emailUnavailable') }}</p>
    <div class="row q-gutter-md items-center">
      <q-toggle v-model="preference.email_enabled" :label="t('alerts.email')" @update:model-value="save" />
      <q-select v-model="preference.minimum_severity" outlined dense emit-value map-options class="bg-white" style="min-width: 220px" :label="t('alerts.minimum')" :options="(['critical', 'high', 'medium', 'low'] as const).map((value) => ({ value, label: t(`severity.${value}`) }))" @update:model-value="save" />
    </div>
  </template>
</template>
