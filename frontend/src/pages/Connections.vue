<script setup lang="ts">
import { useQuasar } from 'quasar';
import { computed, onMounted, reactive, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, newIdempotencyKey, type Connection, type Pool } from '../services/api';
import { dateTime } from '../services/format';
import { useLabels } from '../services/labels';
import { usePolling } from '../services/poll';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string }>();
const { t } = useI18n();
const labels = useLabels();
const quasar = useQuasar();
const session = useSession();
const connections = ref<Connection[] | null>(null);
const pools = ref<Pool[]>([]);
const error = ref<unknown>(null);
async function load(): Promise<void> {
  try {
    const [c, p] = await Promise.all([api.connections(props.org), api.pools(props.org)]);
    connections.value = c.data;
    pools.value = p.data;
    error.value = null;
  } catch (e) { error.value = e; }
}
const active = (c: Connection): boolean => c.job_status !== null && !['succeeded', 'failed', 'cancelled'].includes(c.job_status);
const polling = usePolling(async () => { await load(); return true; }, { initial: 3000, max: 15_000 });
onMounted(async () => { await load(); polling.start(); });

/** Modèle à copier : aucun secret, seulement l'emplacement du fichier qui le contient sur l'agent. Les noms sont entre guillemets : « on » ou « 42 » sont permis. */
const snippet = (c: Connection): string => `security:
  allowed_connections: ["${c.name}"]
  allowed_git_hosts: ["${new URL(c.base_url).host}"]
connections:
  "${c.name}":
    id: ${c.id}
    kind: git
    provider: ${c.type}
    host: "${new URL(c.base_url).host}"
    projects: [${c.type === 'github' ? 'compte' : 'groupe'}/projet]
credentials:
  "${c.name}": /run/secrets/${c.type}_read_token`;
async function copy(c: Connection): Promise<void> {
  await navigator.clipboard.writeText(snippet(c));
  quasar.notify({ message: t('connections.copied'), color: 'positive' });
}

const dialog = ref(false);
const busy = ref(false);
const formError = ref<unknown>(null);
const form = reactive({ name: '', type: 'gitlab' as Connection['type'], base_url: 'https://', pool_id: '' });
const types = [{ value: 'gitlab', label: 'GitLab' }, { value: 'github', label: 'GitHub' }];
const chooseType = (type: Connection['type']): void => { form.base_url = type === 'github' ? 'https://github.com' : 'https://'; };
const poolOptions = computed(() => pools.value.filter((p) => ['connection.verify', 'repository.scan'].every((type) => (p.allowed_job_types as string[]).includes(type))).map((p) => ({ value: p.id, label: p.name })));
let key = '';
function open(): void {
  Object.assign(form, { name: '', type: 'gitlab', base_url: 'https://', pool_id: poolOptions.value[0]?.value ?? '' });
  key = newIdempotencyKey();
  formError.value = null;
  dialog.value = true;
}
async function create(): Promise<void> {
  busy.value = true;
  formError.value = null;
  try {
    await api.createConnection(props.org, { ...form, base_url: form.base_url.trim().replace(/\/$/, '') }, key);
    dialog.value = false;
    await load();
  } catch (e) {
    formError.value = e;
    key = newIdempotencyKey();
  } finally { busy.value = false; }
}
async function verify(c: Connection): Promise<void> {
  try { await api.verifyConnection(props.org, c.id, newIdempotencyKey()); await load(); polling.start(); } catch (e) { error.value = e; }
}
</script>

<template>
  <div class="row items-center justify-between q-mb-md">
    <h1 class="q-mb-none">{{ t('connections.title') }}</h1>
    <q-btn v-if="session.can('manageInfrastructure') && poolOptions.length" color="primary" no-caps unelevated :label="t('connections.new')" @click="open" />
  </div>
  <ErrorBanner :error="error" :retry="load" />
  <p v-if="connections?.length === 0">{{ poolOptions.length ? t('connections.empty') : t('connections.noPool') }}</p>
  <q-card v-for="c in connections ?? []" :key="c.id" flat bordered class="q-mb-md" :data-testid="`connection-${c.name}`">
    <q-card-section>
      <div class="row items-center justify-between">
        <h2 class="q-mt-none">{{ c.name }} <span class="mono">{{ c.base_url }}</span></h2>
        <q-btn v-if="session.can('manageInfrastructure')" outline no-caps color="primary" :loading="active(c)" :disable="c.agents_ready === 0" :label="t('connections.verify')" @click="verify(c)" />
      </div>
      <dl class="facts">
        <dt>{{ t('common.status') }}</dt><dd><StatusChip :status="c.status" :label="t(`connectionStatus.${c.status}`)" /><span v-if="c.error_code"> : {{ labels.error(c.error_code) }}</span><span v-if="active(c)"> · {{ t('connections.verifying') }}</span></dd>
        <dt>{{ t('connections.agentsReady') }}</dt><dd>{{ c.agents_ready }}</dd>
        <dt>{{ t('connections.lastVerified') }}</dt><dd>{{ dateTime(c.last_verified_at) }}</dd>
        <template v-if="c.verification">
          <template v-if="c.verification.provider_version"><dt>{{ t('connections.provider') }}</dt><dd class="mono">{{ c.verification.provider_version }}</dd></template>
          <dt>{{ t('connections.token') }}</dt><dd><StatusChip :status="c.verification.token.write_access === 'none' ? 'verified' : c.verification.token.write_access === 'present' ? 'error' : 'unknown'" :label="t(`writeAccess.${c.verification.token.write_access}`)" /></dd>
          <dt>{{ t('connections.expires') }}</dt><dd>{{ c.verification.token.expires_at ?? t('connections.noExpiry') }}</dd>
          <dt>{{ t('connections.projects') }}</dt><dd><div v-for="p in c.verification.projects" :key="p.project_key" class="mono">{{ p.path }}</div><template v-if="c.verification.projects.length === 0">{{ t('common.none') }}</template></dd>
          <template v-if="c.verification.patterns.length"><dt>{{ t('connections.patterns') }}</dt><dd class="mono">{{ c.verification.patterns.join(', ') }}</dd></template>
        </template>
      </dl>
      <ul v-if="c.verification?.warnings.length"><li v-for="w in c.verification.warnings" :key="w">{{ labels.warning(w) }}</li></ul>
      <p v-if="c.agents_ready === 0" class="q-mt-md">{{ t('connections.noAgent') }}</p>
    </q-card-section>
    <q-expansion-item v-if="session.can('manageInfrastructure')" :label="t('connections.setup')" :default-opened="c.status === 'unverified' && c.agents_ready === 0">
      <q-card-section><p>{{ t('connections.setupHelp') }} {{ t('connections.noSecret') }}</p><p>{{ t(`connections.tokenHelp.${c.type}`) }}</p><pre class="mono config" data-testid="agent-config">{{ snippet(c) }}</pre><q-btn flat no-caps :label="t('agents.copy')" @click="copy(c)" /></q-card-section>
    </q-expansion-item>
  </q-card>

  <q-dialog v-model="dialog">
    <q-card style="width: 460px">
      <q-form @submit="create">
        <q-card-section class="text-h6">{{ t('connections.new') }}</q-card-section>
        <q-card-section class="q-gutter-sm">
          <ErrorBanner :error="formError" />
          <p>{{ t('connections.noSecret') }}</p>
          <q-input v-model="form.name" outlined maxlength="63" :label="t('common.name')" :hint="t('applications.slugHint')" :rules="[(v: string) => /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(v) || t('applications.slugHint')]" />
          <q-select v-model="form.type" outlined emit-value map-options :label="t('connections.type')" :options="types" @update:model-value="chooseType" />
          <q-input v-model="form.base_url" outlined maxlength="255" :label="t('connections.url')" :hint="t('connections.urlHint')" :rules="[(v: string) => /^https:\/\/[a-z0-9.-]+(:\d+)?\/?$/.test(v.trim()) || t('connections.urlHint')]" />
          <q-select v-model="form.pool_id" outlined emit-value map-options :label="t('connections.pool')" :options="poolOptions" />
        </q-card-section>
        <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.cancel')" /><q-btn color="primary" unelevated no-caps type="submit" :loading="busy" :label="t('common.create')" /></q-card-actions>
      </q-form>
    </q-card>
  </q-dialog>
</template>
