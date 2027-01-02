<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useQuasar } from 'quasar';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, newIdempotencyKey, type Application, type MachineToken, type Pool } from '../services/api';
import { dateTime } from '../services/format';
import { usePagedList } from '../services/list';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string }>();
const { t } = useI18n();
const quasar = useQuasar();
const session = useSession();
const list = usePagedList((cursor) => api.machineTokens(props.org, cursor));
const applications = ref<Application[]>([]);
const pools = ref<Pool[]>([]);
const error = ref<unknown>(null);
async function load(): Promise<void> {
  error.value = null;
  try { [{ data: applications.value }, { data: pools.value }] = await Promise.all([api.applications(props.org), api.pools(props.org), list.reload()]); } catch (e) { error.value = e; }
}
onMounted(load);

const dialog = ref<'new' | 'token' | 'revoke' | null>(null);
const token = ref<MachineToken | null>(null);
const isOpen = computed({ get: () => dialog.value !== null, set: (v) => { if (!v) { dialog.value = null; token.value = null; } } });
const busy = ref(false);
const formError = ref<unknown>(null);
const form = reactive({ name: '', application_id: '', pool_id: '', abilities: ['sbom.write', 'deployment.write'] as MachineToken['abilities'], expires_in_days: 90, reason: '' });
let key = '';
function open(kind: 'new' | 'revoke', target: MachineToken | null = null): void {
  Object.assign(form, { name: '', application_id: applications.value[0]?.id ?? '', pool_id: pools.value[0]?.id ?? '', abilities: ['sbom.write', 'deployment.write'], expires_in_days: 90, reason: '' });
  key = newIdempotencyKey();
  token.value = target;
  formError.value = null;
  dialog.value = kind;
}
async function submit(): Promise<void> {
  busy.value = true;
  formError.value = null;
  try {
    if (dialog.value === 'revoke' && token.value) { await api.revokeMachineToken(props.org, token.value.id, form.reason); dialog.value = null; }
    else {
      const { name, application_id, pool_id, abilities, expires_in_days } = form;
      token.value = await api.createMachineToken(props.org, { name: name.trim(), application_id, pool_id, abilities, expires_in_days: Number(expires_in_days) }, key);
      dialog.value = 'token';
    }
    await list.reload();
  } catch (e) {
    formError.value = e;
    key = newIdempotencyKey();
  } finally { busy.value = false; }
}
async function copy(): Promise<void> {
  await navigator.clipboard.writeText(token.value?.token ?? '');
  quasar.notify({ message: t('ci.copied'), color: 'positive' });
}
const origin = window.location.origin;
// Syft et Trivy relisent l'image par son empreinte : le document dit alors de quelle image il parle.
const example = `# APPGUARDIAN_TOKEN : variable masquée et protégée. IMAGE, DIGEST (sha256:…) et COMMIT viennent de l'étape de construction.
syft "registry:$IMAGE@$DIGEST" -o cyclonedx-json@1.6=sbom.json
curl --fail-with-body --proto '=https' \\
  -H "Authorization: Bearer $APPGUARDIAN_TOKEN" -H "Content-Type: application/octet-stream" \\
  -H "X-Content-SHA256: $(sha256sum sbom.json | cut -d' ' -f1)" -H "X-Content-Size: $(stat -c %s sbom.json)" \\
  --data-binary @sbom.json "${origin}/api/v1/ci/sboms?image=$IMAGE&digest=$DIGEST&commit=$COMMIT"

# Après une mise en ligne réussie
curl --fail-with-body --proto '=https' \\
  -H "Authorization: Bearer $APPGUARDIAN_TOKEN" -H "Content-Type: application/json" -H "Idempotency-Key: $(cat /proc/sys/kernel/random/uuid)" \\
  -d "{\\"environment\\":\\"production\\",\\"resources\\":[{\\"component\\":\\"app\\",\\"image\\":\\"$IMAGE\\",\\"digest\\":\\"$DIGEST\\"}]}" \\
  "${origin}/api/v1/ci/deployments"`;
</script>

<template>
  <div class="row items-center justify-between"><h1>{{ t('ci.title') }}</h1><q-btn v-if="session.can('manageInfrastructure') && applications.length && pools.length" color="primary" unelevated no-caps :label="t('ci.new')" @click="open('new')" /></div>
  <p>{{ t('ci.help') }}</p>
  <ErrorBanner :error="error ?? list.error.value" :retry="load" />
  <p v-if="!error && !(applications.length && pools.length)">{{ t('ci.requirement') }}</p>
  <p v-if="!list.loading.value && !list.items.value.length">{{ t('ci.empty') }}</p>
  <q-markup-table v-else-if="list.items.value.length" flat bordered data-testid="tokens">
    <thead><tr><th class="text-left">{{ t('common.name') }}</th><th class="text-left">{{ t('findings.application') }}</th><th class="text-left">{{ t('ci.abilities') }}</th><th class="text-left">{{ t('common.status') }}</th><th class="text-left">{{ t('ci.lastUsed') }}</th><th class="text-left">{{ t('ci.expires') }}</th><th /></tr></thead>
    <tbody>
      <tr v-for="m in list.items.value" :key="m.id">
        <td>{{ m.name }}</td><td>{{ m.application_name }}</td><td>{{ m.abilities.map((a) => t(`ability['${a}']`)).join(', ') }}</td><td><StatusChip :status="m.status" :label="t(`tokenStatus.${m.status}`)" /></td><td>{{ dateTime(m.last_used_at) }}</td><td>{{ dateTime(m.expires_at) }}</td>
        <td class="text-right"><q-btn v-if="m.status === 'active' && session.can('manageInfrastructure')" flat dense no-caps color="negative" :label="t('ci.revoke')" @click="open('revoke', m)" /></td>
      </tr>
    </tbody>
  </q-markup-table>
  <q-btn v-if="list.cursor.value" flat no-caps :label="t('common.more')" @click="list.more" />
  <h2>{{ t('ci.example') }}</h2>
  <pre class="config mono" data-testid="example">{{ example }}</pre>

  <q-dialog v-model="isOpen">
    <q-card style="width: 520px">
      <template v-if="dialog === 'token' && token">
        <q-card-section class="text-h6">{{ t('ci.token') }}</q-card-section>
        <q-card-section><p>{{ t('ci.tokenHelp') }}</p><code class="mono" data-testid="machine-token">{{ token.token }}</code></q-card-section>
        <q-card-actions align="right"><q-btn flat no-caps :label="t('agents.copy')" @click="copy" /><q-btn v-close-popup unelevated no-caps color="primary" :label="t('common.close')" /></q-card-actions>
      </template>
      <q-form v-else @submit="submit">
        <q-card-section class="text-h6">{{ t(dialog === 'revoke' ? 'ci.revoke' : 'ci.new') }}</q-card-section>
        <q-card-section class="q-gutter-sm">
          <ErrorBanner :error="formError" />
          <template v-if="dialog === 'revoke'"><p>{{ t('ci.revokeConfirm', { name: token?.name }) }}</p><q-input v-model="form.reason" outlined maxlength="500" :label="t('common.reason')" :rules="[(v: string) => v.trim().length >= 3 || t('common.required')]" /></template>
          <template v-else>
            <q-input v-model="form.name" outlined maxlength="100" :label="t('common.name')" :rules="[(v: string) => !!v.trim() || t('common.required')]" />
            <q-select v-model="form.application_id" outlined emit-value map-options :label="t('findings.application')" :options="applications.map((a) => ({ value: a.id, label: a.name }))" />
            <q-select v-model="form.pool_id" outlined emit-value map-options :label="t('ci.pool')" :hint="t('ci.poolHint')" :options="pools.map((p) => ({ value: p.id, label: p.name }))" />
            <q-option-group v-model="form.abilities" type="checkbox" :options="(['sbom.write', 'deployment.write'] as const).map((value) => ({ value, label: t(`ability['${value}']`) }))" />
            <q-input v-model="form.expires_in_days" outlined type="number" min="1" max="365" :label="t('ci.days')" :rules="[(v: number) => (Number(v) >= 1 && Number(v) <= 365) || '1-365']" />
          </template>
        </q-card-section>
        <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.cancel')" /><q-btn unelevated no-caps type="submit" :disable="dialog === 'new' && !form.abilities.length" :color="dialog === 'revoke' ? 'negative' : 'primary'" :loading="busy" :label="t(dialog === 'revoke' ? 'ci.revoke' : 'common.create')" /></q-card-actions>
      </q-form>
    </q-card>
  </q-dialog>
</template>
