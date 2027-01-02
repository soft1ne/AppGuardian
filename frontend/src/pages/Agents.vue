<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useQuasar } from 'quasar';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, newIdempotencyKey, type Agent, type EnrollmentToken, type Pool, type Zone } from '../services/api';
import { dateTime } from '../services/format';
import { usePagedList } from '../services/list';
import { usePolling } from '../services/poll';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string }>();
const { t } = useI18n();
const quasar = useQuasar();
const session = useSession();
const zones = ref<Zone[]>([]);
const pools = ref<Pool[]>([]);
const error = ref<unknown>(null);
const agents = usePagedList<Agent>((cursor) => api.agents(props.org, cursor));
const poolName = (id: string): string => pools.value.find((p) => p.id === id)?.name ?? id;
const zoneName = (id: string): string => zones.value.find((z) => z.id === id)?.name ?? id;
async function load(): Promise<void> {
  error.value = null;
  try {
    const [z, p] = await Promise.all([api.zones(props.org), api.pools(props.org), agents.reload()]);
    zones.value = z.data;
    pools.value = p.data;
  } catch (e) { error.value = e; }
}
// Ne recharge que la première page : ne perturbe pas une liste déjà dépliée.
const polling = usePolling(async () => { if (agents.cursor.value === null && agents.items.value.length <= 25) await agents.reload(); return true; }, { initial: 10_000, max: 30_000 });
onMounted(async () => { await load(); polling.start(); });

type Dialog = 'zone' | 'pool' | 'token' | 'revoke';
const dialog = ref<Dialog | null>(null);
const isOpen = computed({ get: () => dialog.value !== null, set: (v) => { if (!v) { dialog.value = null; token.value = null; } } });
const ANALYSIS: Pool['allowed_job_types'] = ['connection.verify', 'repository.discover', 'repository.scan', 'image.scan', 'sbom.rescan'];
const CORRECTIONS: Pool['allowed_job_types'] = ['remediation.resolve', 'remediation.verify', 'change.observe'];
const readOnly = (p: Pool): boolean => !p.allowed_job_types.includes('change.publish') && !CORRECTIONS.every((c) => p.allowed_job_types.includes(c));
async function allowCorrections(pool: Pool): Promise<void> {
  error.value = null;
  try { await api.updatePool(props.org, pool.id, [...new Set([...pool.allowed_job_types, ...CORRECTIONS])]); await load(); } catch (e) { error.value = e; }
}
const form = reactive({ use: 'agent' as 'agent' | 'publisher', name: '', network_mode: 'restricted' as Zone['network_mode'], zone_id: '', reason: '' });
const token = ref<EnrollmentToken | null>(null);
const target = ref<Agent | null>(null);
const busy = ref(false);
const formError = ref<unknown>(null);
let key = '';
function open(kind: Dialog, agent: Agent | null = null): void {
  Object.assign(form, { use: 'agent', name: '', network_mode: 'restricted', zone_id: zones.value[0]?.id ?? '', reason: '' });
  key = newIdempotencyKey();
  target.value = agent;
  formError.value = null;
  dialog.value = kind;
}
async function submit(): Promise<void> {
  busy.value = true;
  formError.value = null;
  try {
    if (dialog.value === 'zone') await api.createZone(props.org, { name: form.name, network_mode: form.network_mode }, key);
    if (dialog.value === 'pool') await api.createPool(props.org, { name: form.name, zone_id: form.zone_id, allowed_job_types: form.use === 'publisher' ? ['change.publish'] : [...ANALYSIS, ...CORRECTIONS] }, key);
    if (dialog.value === 'revoke' && target.value) await api.revokeAgent(props.org, target.value.id, form.reason);
    dialog.value = null;
    await load();
  } catch (e) {
    formError.value = e;
    key = newIdempotencyKey();
  } finally { busy.value = false; }
}
async function enroll(pool: Pool): Promise<void> {
  error.value = null;
  try {
    token.value = await api.enrollmentToken(props.org, pool.id);
    dialog.value = 'token';
  } catch (e) { error.value = e; }
}
async function copy(): Promise<void> {
  await navigator.clipboard.writeText(token.value?.token ?? '');
  quasar.notify({ message: t('agents.copied'), color: 'positive' });
}
</script>

<template>
  <h1>{{ t('agents.title') }}</h1>
  <ErrorBanner :error="error ?? agents.error.value" :retry="load" />
  <p v-if="!agents.loading.value && agents.items.value.length === 0">{{ t('agents.noAgent') }}</p>
  <q-markup-table v-else-if="agents.items.value.length" flat bordered>
    <thead><tr><th class="text-left">{{ t('common.name') }}</th><th class="text-left">{{ t('common.status') }}</th><th class="text-left">{{ t('agents.pool') }}</th><th class="text-left">{{ t('agents.version') }}</th><th class="text-right">{{ t('agents.capacity') }}</th><th class="text-left">{{ t('agents.lastSeen') }}</th><th /></tr></thead>
    <tbody>
      <tr v-for="a in agents.items.value" :key="a.id">
        <td>{{ a.name }}</td>
        <td><StatusChip :status="a.status === 'revoked' ? 'revoked' : a.connectivity" :label="t(`connectivity.${a.status === 'revoked' ? 'revoked' : a.connectivity}`)" /></td>
        <td>{{ poolName(a.pool_id) }}</td><td class="mono">{{ a.version }}</td><td class="text-right">{{ a.effective_capacity }}</td><td>{{ dateTime(a.last_seen_at) }}</td>
        <td class="text-right"><q-btn v-if="a.status === 'active' && session.can('manageInfrastructure')" flat dense no-caps color="negative" :label="t('agents.revoke')" @click="open('revoke', a)" /></td>
      </tr>
    </tbody>
  </q-markup-table>
  <q-btn v-if="agents.cursor.value" flat no-caps :label="t('common.more')" @click="agents.more" />

  <div class="row items-center justify-between"><h2>{{ t('agents.pools') }}</h2><q-btn v-if="zones.length && session.can('manageInfrastructure')" flat no-caps color="primary" :label="t('agents.newPool')" @click="open('pool')" /></div>
  <p v-if="pools.length === 0">{{ t('agents.noZone') }}</p>
  <q-list v-else bordered separator class="bg-white">
    <q-item v-for="p in pools" :key="p.id">
      <q-item-section><q-item-label>{{ p.name }}</q-item-label><q-item-label caption>{{ zoneName(p.zone_id) }}</q-item-label></q-item-section>
      <q-item-section v-if="session.can('manageInfrastructure')" side><div class="row q-gutter-sm"><q-btn v-if="readOnly(p)" flat no-caps color="primary" :label="t('agents.allowCorrections')" @click="allowCorrections(p)" /><q-btn outline no-caps color="primary" :label="t('agents.enroll')" @click="enroll(p)" /></div></q-item-section>
    </q-item>
  </q-list>

  <div class="row items-center justify-between"><h2>{{ t('agents.zones') }}</h2><q-btn v-if="session.can('manageInfrastructure')" flat no-caps color="primary" :label="t('agents.newZone')" @click="open('zone')" /></div>
  <q-list v-if="zones.length" bordered separator class="bg-white"><q-item v-for="z in zones" :key="z.id"><q-item-section>{{ z.name }}</q-item-section><q-item-section side>{{ t(`networkMode.${z.network_mode}`) }}</q-item-section></q-item></q-list>

  <q-dialog v-model="isOpen">
    <q-card style="width: 460px">
      <template v-if="dialog === 'token' && token">
        <q-card-section class="text-h6">{{ t('agents.token') }}</q-card-section>
        <q-card-section><p>{{ t('agents.tokenHelp', { time: dateTime(token.expires_at) }) }}</p><code class="mono" data-testid="enrollment-token">{{ token.token }}</code></q-card-section>
        <q-card-actions align="right"><q-btn flat no-caps :label="t('agents.copy')" @click="copy" /><q-btn v-close-popup unelevated no-caps color="primary" :label="t('common.close')" /></q-card-actions>
      </template>
      <q-form v-else @submit="submit">
        <q-card-section class="text-h6">{{ dialog === 'zone' ? t('agents.newZone') : dialog === 'pool' ? t('agents.newPool') : t('agents.revoke') }}</q-card-section>
        <q-card-section class="q-gutter-sm">
          <ErrorBanner :error="formError" />
          <template v-if="dialog === 'revoke'">
            <p>{{ t('agents.revokeConfirm', { name: target?.name }) }}</p>
            <q-input v-model="form.reason" outlined maxlength="500" :label="t('common.reason')" :rules="[(v: string) => v.trim().length >= 3 || t('common.required')]" />
          </template>
          <template v-else>
            <q-input v-model="form.name" outlined maxlength="100" :label="t('common.name')" :rules="[(v: string) => !!v.trim() || t('common.required')]" />
            <q-select v-if="dialog === 'zone'" v-model="form.network_mode" outlined emit-value map-options :label="t('agents.networkMode')" :options="['restricted', 'connected', 'airgap'].map((value) => ({ value, label: t(`networkMode.${value}`) }))" />
            <q-option-group v-if="dialog === 'pool'" v-model="form.use" :aria-label="t('agents.poolUse')" :options="[{ value: 'agent', label: t('agents.poolAgent') }, { value: 'publisher', label: t('agents.poolPublisher') }]" />
            <q-select v-if="dialog === 'pool'" v-model="form.zone_id" outlined emit-value map-options :label="t('applications.zone')" :options="zones.map((z) => ({ value: z.id, label: z.name }))" />
          </template>
        </q-card-section>
        <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.cancel')" /><q-btn unelevated no-caps type="submit" :color="dialog === 'revoke' ? 'negative' : 'primary'" :loading="busy" :label="dialog === 'revoke' ? t('agents.revoke') : t('common.create')" /></q-card-actions>
      </q-form>
    </q-card>
  </q-dialog>
</template>
