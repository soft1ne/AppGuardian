<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ApplicationTabs from '../components/ApplicationTabs.vue';
import AssessmentState from '../components/AssessmentState.vue';
import ComponentList from '../components/ComponentList.vue';
import ErrorBanner from '../components/ErrorBanner.vue';
import FindingList from '../components/FindingList.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, newIdempotencyKey, type Application, type Connection, type Environment, type Resource } from '../services/api';
import { dateTime } from '../services/format';
import { usePagedList } from '../services/list';
import { usePolling } from '../services/poll';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const session = useSession();
const application = ref<Application | null>(null);
const environments = ref<Environment[]>([]);
const resources = ref<Resource[]>([]);
const error = ref<unknown>(null);
const scans = usePagedList((cursor) => api.scans(props.org, props.id, cursor));
const findingList = ref<{ reload: () => void } | null>(null);
const platformList = ref<{ reload: () => void } | null>(null);
const libraryList = ref<{ reload: () => void } | null>(null);
async function loadState(): Promise<void> {
  const [a, r] = await Promise.all([api.application(props.org, props.id), api.resources(props.org, props.id), scans.reload()]);
  application.value = a;
  resources.value = r.data;
}
async function load(): Promise<void> {
  error.value = null;
  try {
    [{ data: environments.value }] = await Promise.all([api.environments(props.org, props.id), loadState()]);
  } catch (e) { error.value = e; }
}
const pending = (): number => scans.items.value.filter((s) => s.status === 'pending').length;
// Les listes ne sont rechargées que lorsqu'un résultat vient d'être enregistré : elles ne bougent pas pendant la lecture.
const polling = usePolling(async () => {
  const before = pending();
  await loadState();
  if (pending() < before) for (const list of [findingList, platformList, libraryList]) list.value?.reload();
  return pending() > 0;
});
onMounted(async () => { await load(); if (pending()) polling.start(); });

const launching = ref<string | null>(null);
async function launch(resource: Resource): Promise<void> {
  launching.value = resource.id;
  error.value = null;
  try { await api.launchScan(props.org, props.id, resource.id, newIdempotencyKey()); await loadState(); polling.start(); } catch (e) { error.value = e; } finally { launching.value = null; }
}

const dialog = ref(false);
const busy = ref(false);
const formError = ref<unknown>(null);
const connections = ref<Connection[]>([]);
const form = reactive({ connection_id: '', project_key: '', role: 'backend' as Resource['role'], default_ref: '' });
const selected = computed(() => connections.value.find((c) => c.id === form.connection_id) ?? null);
const projects = computed(() => (selected.value?.verification?.projects ?? []).map((p) => ({ value: p.project_key, label: p.path })));
const patterns = computed(() => selected.value?.verification?.patterns ?? []);
let key = '';
async function open(): Promise<void> {
  error.value = null;
  try { connections.value = (await api.connections(props.org)).data.filter((c) => c.status === 'verified'); } catch (e) { error.value = e; return; }
  Object.assign(form, { connection_id: connections.value[0]?.id ?? '', project_key: '', role: 'backend', default_ref: '' });
  key = newIdempotencyKey();
  formError.value = null;
  dialog.value = true;
}
async function link(): Promise<void> {
  busy.value = true;
  formError.value = null;
  try {
    const { default_ref, ...body } = form;
    await api.linkResource(props.org, props.id, { ...body, ...(default_ref.trim() ? { default_ref: default_ref.trim() } : {}) }, key);
    dialog.value = false;
    await loadState();
  } catch (e) {
    formError.value = e;
    key = newIdempotencyKey();
  } finally { busy.value = false; }
}
</script>

<template>
  <ErrorBanner :error="error" :retry="load" />
  <template v-if="application">
    <h1>{{ application.name }} <span v-if="application.archived_at" class="text-grey-8 text-body1">({{ t('applications.archived') }})</span></h1>
    <ApplicationTabs :id="id" :org="org" />
    <dl class="facts">
      <dt>{{ t('common.slug') }}</dt><dd class="mono">{{ application.slug }}</dd>
      <dt>{{ t('applications.criticality') }}</dt><dd>{{ t(`criticality.${application.criticality}`) }}</dd>
      <dt>{{ t('applications.exposure') }}</dt><dd>{{ t(`exposure.${application.exposure}`) }}</dd>
    </dl>
    <h2>{{ t('applications.evidence') }}</h2>
    <!-- Source, build et runtime restent séparés (invariant 10) ; la conformité est une question à part. -->
    <div class="row q-col-gutter-md">
      <div class="col-12 col-sm-6 col-md-3"><q-card flat bordered data-testid="scope-source"><q-card-section><strong>{{ t('applications.source') }}</strong><div><AssessmentState :value="application.source" help /></div></q-card-section></q-card></div>
      <div v-for="scope in (['build', 'runtime'] as const)" :key="scope" class="col-12 col-sm-6 col-md-3"><q-card flat bordered :data-testid="`scope-${scope}`"><q-card-section><strong>{{ t(`applications.${scope}`) }}</strong><div><StatusChip :status="application[scope]" :label="t(`evidenceState.${application[scope]}`)" /></div></q-card-section></q-card></div>
      <div class="col-12 col-sm-6 col-md-3"><q-card flat bordered data-testid="compliance"><q-card-section><strong>{{ t('applications.compliance') }}</strong><div><StatusChip :status="application.compliance" :label="t(`compliance.${application.compliance}`)" /></div></q-card-section></q-card></div>
    </div>

    <div class="row items-center justify-between"><h2>{{ t('applications.resources') }}</h2><q-btn v-if="session.can('writeApplications') && session.can('readInfrastructure')" flat no-caps color="primary" :label="t('applications.link')" @click="open" /></div>
    <p v-if="resources.length === 0">{{ t('applications.noResource') }}</p>
    <q-list v-else bordered separator class="bg-white" data-testid="resources">
      <q-item v-for="r in resources" :key="r.id">
        <q-item-section><q-item-label>{{ r.display_name }}</q-item-label><q-item-label caption>{{ t(`resourceRole.${r.role}`) }} · <span class="mono">{{ r.default_ref }}</span></q-item-label></q-item-section>
        <q-item-section><AssessmentState :value="r.assessment" /></q-item-section>
        <q-item-section v-if="session.can('runScans')" side><q-btn outline no-caps color="primary" :loading="launching === r.id" :label="t('applications.scan')" @click="launch(r)" /></q-item-section>
      </q-item>
    </q-list>

    <template v-if="resources.length">
      <h2>{{ t('scans.list') }}</h2>
      <ErrorBanner :error="scans.error.value" :retry="scans.reload" />
      <p v-if="!scans.loading.value && scans.items.value.length === 0">{{ t('scans.empty') }}</p>
      <q-markup-table v-else-if="scans.items.value.length" flat bordered data-testid="scans">
        <thead><tr><th class="text-left">{{ t('common.createdAt') }}</th><th class="text-left">{{ t('findings.repository') }}</th><th class="text-left">{{ t('scans.commit') }}</th><th class="text-left">{{ t('scans.job') }}</th><th class="text-left">{{ t('scans.coverage') }}</th></tr></thead>
        <tbody>
          <tr v-for="s in scans.items.value" :key="s.id">
            <td><router-link :to="{ name: 'scan', params: { org, id: s.id } }">{{ dateTime(s.created_at) }}</router-link></td><td>{{ s.resource_name }}</td><td class="mono">{{ s.commit?.slice(0, 12) ?? t('common.none') }}</td>
            <td><StatusChip :status="s.job_status" :label="t(`jobStatus.${s.job_status}`)" /></td>
            <td><StatusChip v-if="s.completeness" :status="s.completeness" :label="t(`completeness.${s.completeness}`)" /><StatusChip v-else :status="s.status" :label="t(`scanStatus.${s.status}`)" /></td>
          </tr>
        </tbody>
      </q-markup-table>
      <q-btn v-if="scans.cursor.value" flat no-caps :label="t('common.more')" @click="scans.more" />

      <h2>{{ t('applications.findings') }}</h2>
      <FindingList ref="findingList" :org="org" :application-id="id" />
      <h2>{{ t('applications.platforms') }}</h2>
      <ComponentList ref="platformList" :org="org" :application-id="id" type="platform" />
      <h2>{{ t('applications.dependencies') }}</h2>
      <ComponentList ref="libraryList" :org="org" :application-id="id" type="library" />
    </template>
    <h2>{{ t('applications.environments') }}</h2>
    <p v-if="environments.length === 0">{{ t('common.empty') }}</p>
    <q-list v-else bordered separator class="bg-white"><q-item v-for="e in environments" :key="e.id"><q-item-section>{{ e.slug }}</q-item-section><q-item-section side>{{ e.kind }}</q-item-section></q-item></q-list>
  </template>

  <q-dialog v-model="dialog">
    <q-card style="width: 480px">
      <q-form @submit="link">
        <q-card-section class="text-h6">{{ t('applications.link') }}</q-card-section>
        <q-card-section v-if="connections.length === 0">{{ t('applications.noConnection') }}</q-card-section>
        <q-card-section v-else class="q-gutter-sm">
          <ErrorBanner :error="formError" />
          <q-select v-model="form.connection_id" outlined emit-value map-options :label="t('applications.connection')" :options="connections.map((c) => ({ value: c.id, label: c.name }))" @update:model-value="form.project_key = ''" />
          <q-select v-model="form.project_key" outlined emit-value map-options :use-input="patterns.length > 0" new-value-mode="add-unique" :label="t('applications.project')" :hint="patterns.length ? t('applications.projectHint', { patterns: patterns.join(', ') }) : undefined" :options="projects" :rules="[(v: string) => !!v || t('common.required')]" />
          <q-select v-model="form.role" outlined emit-value map-options :label="t('applications.role')" :options="(['backend', 'frontend', 'worker', 'db', 'other'] as Resource['role'][]).map((value) => ({ value, label: t(`resourceRole.${value}`) }))" />
          <q-input v-model="form.default_ref" outlined maxlength="255" placeholder="refs/heads/main" :label="t('applications.ref')" :hint="t('applications.refHint')" />
        </q-card-section>
        <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.cancel')" /><q-btn v-if="connections.length" color="primary" unelevated no-caps type="submit" :loading="busy" :label="t('applications.link')" /></q-card-actions>
      </q-form>
    </q-card>
  </q-dialog>
</template>
