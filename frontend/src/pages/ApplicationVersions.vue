<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ApplicationTabs from '../components/ApplicationTabs.vue';
import ErrorBanner from '../components/ErrorBanner.vue';
import SeverityLabel from '../components/SeverityLabel.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, newIdempotencyKey, type Application, type DeployedSubject, type Environment, type MaintenancePlan, type Zone } from '../services/api';
import { dateTime } from '../services/format';
import { useLabels } from '../services/labels';
import { usePagedList } from '../services/list';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const labels = useLabels();
const session = useSession();
const application = ref<Application | null>(null);
const environments = ref<Environment[]>([]);
const zones = ref<Zone[]>([]);
const sources = ref<MaintenancePlan['sources']>([]);
const error = ref<unknown>(null);
const deployments = usePagedList((cursor) => api.deployments(props.org, props.id, cursor));
const exposures = usePagedList((cursor) => api.exposures(props.org, props.id, { cursor, status: 'open' }));
const imports = usePagedList((cursor) => api.imports(props.org, props.id, cursor));
async function load(): Promise<void> {
  error.value = null;
  try {
    const [a, e, p, z] = await Promise.all([api.application(props.org, props.id), api.environments(props.org, props.id), api.plan(props.org, props.id),
      session.can('readInfrastructure') ? api.zones(props.org) : Promise.resolve({ data: [] as Zone[] }), deployments.reload(), exposures.reload(), imports.reload()]);
    application.value = a; environments.value = e.data; sources.value = p.sources; zones.value = z.data;
  } catch (e) { error.value = e; }
}
onMounted(load);

const dialog = ref<'declare' | 'environment' | null>(null);
const isOpen = computed({ get: () => dialog.value !== null, set: (v) => { if (!v) dialog.value = null; } });
const busy = ref(false);
const formError = ref<unknown>(null);
const form = reactive({ environment_id: '', component: 'app', subject: 'commit' as 'commit' | 'image' | 'removed', commit: '', image: '', digest: '', version: '', slug: 'production', kind: 'prod' as Environment['kind'], zone_id: '' });
const COMMIT = /^([0-9a-f]{40}|[0-9a-f]{64})$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const IMAGE = /^[a-z0-9]([a-z0-9._/:-]{0,253}[a-z0-9])?$/;
const SLUG = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
const valid = (pattern: RegExp) => (v: string) => pattern.test(v) || t('versions.invalid');
const lastCommit = computed(() => (sources.value.length === 1 ? sources.value[0]?.commit ?? null : null));
const received = computed(() => imports.items.value.filter((i) => i.status === 'accepted'));
let key = '';
function open(kind: 'declare' | 'environment'): void {
  Object.assign(form, { environment_id: (environments.value.find((e) => e.kind === 'prod') ?? environments.value[0])?.id ?? '', zone_id: zones.value[0]?.id ?? '', commit: '', image: '', digest: '', version: '' });
  key = newIdempotencyKey();
  formError.value = null;
  dialog.value = kind;
}
function useImport(id: string): void {
  const found = received.value.find((i) => i.id === id);
  if (found) Object.assign(form, { image: found.image, digest: found.digest });
}
async function submit(): Promise<void> {
  busy.value = true;
  formError.value = null;
  try {
    if (dialog.value === 'environment') await api.createEnvironment(props.org, props.id, { slug: form.slug, kind: form.kind, zone_id: form.zone_id }, key);
    else {
      const resource: DeployedSubject = form.subject === 'commit' ? { component: form.component, commit: form.commit } : form.subject === 'image' ? { component: form.component, image: form.image, digest: form.digest } : { component: form.component, removed: true };
      await api.declareDeployment(props.org, props.id, { environment_id: form.environment_id, ...(form.version.trim() ? { version: form.version.trim() } : {}), resources: [resource] }, key);
    }
    dialog.value = null;
    await load();
  } catch (e) {
    formError.value = e;
    key = newIdempotencyKey();
  } finally { busy.value = false; }
}
const short = (reference: string | null): string => reference?.replace('sha256:', '').slice(0, 12) ?? t('common.none');
</script>

<template>
  <ErrorBanner :error="error" :retry="load" />
  <template v-if="application">
    <h1>{{ application.name }}</h1>
    <ApplicationTabs :id="id" :org="org" />
    <p>{{ t('versions.help') }}</p>
    <div v-if="session.can('writeApplications')" class="q-gutter-sm q-mb-md">
      <q-btn v-if="environments.length" color="primary" unelevated no-caps :label="t('versions.declare')" @click="open('declare')" />
      <q-btn v-if="zones.length" outline color="primary" no-caps :label="t('versions.newEnvironment')" @click="open('environment')" />
    </div>
    <p v-if="!environments.length">{{ t('versions.noEnvironment') }}</p>

    <h2>{{ t('versions.history') }}</h2>
    <ErrorBanner :error="deployments.error.value" :retry="deployments.reload" />
    <p v-if="!deployments.loading.value && !deployments.items.value.length">{{ t('versions.empty') }}</p>
    <q-markup-table v-else-if="deployments.items.value.length" flat bordered data-testid="deployments">
      <thead><tr><th class="text-left">{{ t('common.createdAt') }}</th><th class="text-left">{{ t('versions.environment') }}</th><th class="text-left">{{ t('plan.version') }}</th><th class="text-left">{{ t('plan.known') }}</th></tr></thead>
      <tbody>
        <tr v-for="d in deployments.items.value" :key="d.id">
          <td>{{ dateTime(d.deployed_at) }}</td><td>{{ d.environment_slug }}</td>
          <td>{{ d.version }}<div v-for="r in d.resources" :key="r.component">{{ r.component }} : <template v-if="r.subject === 'removed'">{{ t('versions.removed') }}</template><template v-else><span class="mono">{{ r.image ? `${r.image}@` : '' }}{{ short(r.reference) }}</span></template> ({{ t(r.in_service ? 'versions.inService' : 'versions.replaced') }})</div></td>
          <td>{{ t(`evidenceState.${d.evidence}`) }}<div v-if="d.author" class="text-caption">{{ t('versions.author') }} {{ d.author }}</div></td>
        </tr>
      </tbody>
    </q-markup-table>
    <q-btn v-if="deployments.cursor.value" flat no-caps :label="t('common.more')" @click="deployments.more" />

    <h2>{{ t('versions.exposures') }}</h2>
    <ErrorBanner :error="exposures.error.value" :retry="exposures.reload" />
    <p v-if="!exposures.loading.value && !exposures.items.value.length">{{ t('versions.noExposure') }}</p>
    <q-markup-table v-else-if="exposures.items.value.length" flat bordered data-testid="exposures">
      <thead><tr><th class="text-left">{{ t('plan.gravity') }}</th><th class="text-left">{{ t('plan.advisory') }}</th><th class="text-left">{{ t('findings.component') }}</th><th class="text-left">{{ t('plan.fixedIn') }}</th><th class="text-left">{{ t('plan.where') }}</th></tr></thead>
      <tbody>
        <tr v-for="e in exposures.items.value" :key="e.id">
          <td><SeverityLabel :severity="e.severity" /></td><td>{{ e.advisory }}<div class="text-caption">{{ e.title }}</div></td><td>{{ e.package }} <span class="mono">{{ e.versions.join(', ') }}</span></td>
          <td><span v-if="e.fixed_versions.length" class="mono">{{ e.fixed_versions.join(', ') }}</span><template v-else>{{ t('findings.noFix') }}</template></td>
          <td>{{ e.environment_slug }} / {{ e.component }}<div v-if="e.reason" class="text-caption">{{ t('versions.reason') }} : {{ labels.limit(e.reason) }}</div></td>
        </tr>
      </tbody>
    </q-markup-table>
    <q-btn v-if="exposures.cursor.value" flat no-caps :label="t('common.more')" @click="exposures.more" />

    <h2>{{ t('versions.imports') }}</h2>
    <ErrorBanner :error="imports.error.value" :retry="imports.reload" />
    <p v-if="!imports.loading.value && !imports.items.value.length">{{ t('versions.noImport') }}</p>
    <q-list v-else-if="imports.items.value.length" bordered separator class="bg-white" data-testid="imports">
      <q-expansion-item v-for="i in imports.items.value" :key="i.id">
        <template #header>
<q-item-section><q-item-label class="mono">{{ i.image }}@{{ short(i.digest) }}</q-item-label><q-item-label caption>{{ dateTime(i.received_at) }}</q-item-label></q-item-section>
          <q-item-section><StatusChip :status="i.status === 'accepted' && i.evaluation ? i.evaluation.state : i.status" :label="i.status === 'accepted' && i.evaluation ? t(`evaluationState.${i.evaluation.state}`) : t(`importStatus.${i.status}`)" /><span v-if="i.error_code" class="text-caption">{{ labels.error(i.error_code) }}</span></q-item-section>
</template>
        <q-card-section>
          <dl class="facts">
            <dt>{{ t('versions.digest') }}</dt><dd class="mono">{{ i.digest }}</dd>
            <dt>{{ t('plan.known') }}</dt><dd>{{ t(i.subject_verified ? 'versions.subjectVerified' : 'versions.subjectUnverified') }}</dd>
            <dt>{{ t('versions.generator') }}</dt><dd>{{ i.generator ?? t('common.none') }}<template v-if="i.spec_version"> (CycloneDX {{ i.spec_version }})</template></dd>
            <template v-if="i.commit"><dt>{{ t('versions.commit') }}</dt><dd class="mono">{{ i.commit }}</dd></template>
            <template v-if="i.evaluation">
<dt>{{ t('plan.evaluated') }}</dt><dd>
{{ t('versions.evaluatedWith', { tool: `Trivy ${i.evaluation.scanner_version ?? '?'}`, date: dateTime(i.evaluation.knowledge_updated_at) }) }}<div v-for="l in i.evaluation.limits" :key="l">{{ labels.limit(l) }}</div>
              <div v-for="c in i.evaluation.ecosystems.filter((x) => x.packages > 0)" :key="c.ecosystem"><StatusChip :status="c.state" :label="`${c.ecosystem} : ${c.packages - c.not_evaluated} / ${c.packages}`" /><span v-if="c.reasons.length" class="text-caption"> {{ c.reasons.map(labels.limit).join(', ') }}</span></div>
</dd>
</template>
          </dl>
        </q-card-section>
      </q-expansion-item>
    </q-list>
    <q-btn v-if="imports.cursor.value" flat no-caps :label="t('common.more')" @click="imports.more" />
  </template>

  <q-dialog v-model="isOpen">
    <q-card style="width: 520px">
      <q-form @submit="submit">
        <q-card-section class="text-h6">{{ t(dialog === 'environment' ? 'versions.newEnvironment' : 'versions.declare') }}</q-card-section>
        <q-card-section class="q-gutter-sm">
          <ErrorBanner :error="formError" />
          <template v-if="dialog === 'environment'">
            <q-select v-model="form.kind" outlined emit-value map-options :label="t('applications.kind')" :options="(['prod', 'preprod', 'staging', 'int', 'dev', 'other'] as const).map((value) => ({ value, label: t(`environmentKind.${value}`) }))" />
            <q-input v-model="form.slug" outlined maxlength="63" :label="t('common.slug')" :rules="[valid(SLUG)]" />
            <q-select v-model="form.zone_id" outlined emit-value map-options :label="t('applications.zone')" :options="zones.map((z) => ({ value: z.id, label: z.name }))" />
          </template>
          <template v-else>
            <q-select v-model="form.environment_id" outlined emit-value map-options :label="t('versions.environment')" :options="environments.map((e) => ({ value: e.id, label: `${t(`environmentKind.${e.kind}`)} (${e.slug})` }))" />
            <q-input v-model="form.component" outlined maxlength="63" :label="t('versions.component')" :hint="t('versions.componentHint')" :rules="[valid(SLUG)]" />
            <q-select v-model="form.subject" outlined emit-value map-options :label="t('versions.subject')" :options="(['commit', 'image', 'removed'] as const).map((value) => ({ value, label: t(`versions.${value}`) }))" />
            <template v-if="form.subject === 'commit'">
              <q-input v-model="form.commit" outlined maxlength="64" :label="t('versions.commit')" :hint="t('versions.commitHint')" :rules="[valid(COMMIT)]" />
              <q-btn v-if="lastCommit" flat dense no-caps color="primary" :label="t('versions.useLastCommit', { commit: lastCommit.slice(0, 12) })" @click="form.commit = lastCommit" />
            </template>
            <template v-if="form.subject === 'image'">
              <q-select v-if="received.length" :model-value="null" outlined emit-value map-options :label="t('versions.received')" :options="received.map((i) => ({ value: i.id, label: `${i.image}@${short(i.digest)}` }))" @update:model-value="useImport" />
              <q-input v-model="form.image" outlined maxlength="255" :label="t('versions.imageName')" :rules="[valid(IMAGE)]" />
              <q-input v-model="form.digest" outlined maxlength="71" :label="t('versions.digest')" :hint="t('versions.digestHint')" :rules="[valid(DIGEST)]" />
            </template>
            <q-input v-model="form.version" outlined maxlength="100" :label="t('versions.readable')" />
          </template>
        </q-card-section>
        <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.cancel')" /><q-btn unelevated no-caps color="primary" type="submit" :loading="busy" :label="t(dialog === 'environment' ? 'common.create' : 'versions.declare')" /></q-card-actions>
      </q-form>
    </q-card>
  </q-dialog>
</template>
