<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, newIdempotencyKey, type PolicyException, type RemediationControl, type RemediationPolicy } from '../services/api';
import { dateTime } from '../services/format';
import { usePagedList } from '../services/list';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string }>();
const { t } = useI18n();
const session = useSession();
const control = ref<RemediationControl | null>(null);
const policy = ref<RemediationPolicy | null>(null);
const exceptions = usePagedList((cursor) => api.exceptions(props.org, cursor));
const error = ref<unknown>(null);
async function load(): Promise<void> {
  error.value = null;
  try { [control.value, policy.value] = await Promise.all([api.remediationControl(props.org), api.remediationPolicy(props.org), exceptions.reload()]); } catch (e) { error.value = e; }
}
onMounted(load);

type Dialog = 'stop' | 'resume' | 'policy' | 'exception';
const dialog = ref<Dialog | null>(null);
const isOpen = computed({ get: () => dialog.value !== null, set: (v) => { if (!v) dialog.value = null; } });
const reason = ref('');
const rules = reactive<RemediationPolicy['rules']>({ allow_major: true, max_introduced_severity: 'none', allow_install_scripts: false, second_person: 'risky', approval_hours: 72 });
const ask = reactive({ rule: 'recent_version' as PolicyException['rule'], ecosystem: 'npm' as PolicyException['ecosystem'], package: '', version: '', expires_in_days: 7 });
const busy = ref(false);
const failed = ref<unknown>(null);
let key = '';
function open(kind: Dialog): void {
  reason.value = '';
  Object.assign(rules, policy.value?.rules);
  Object.assign(ask, { rule: 'recent_version', ecosystem: 'npm', package: '', version: '', expires_in_days: 7 });
  key = newIdempotencyKey();
  failed.value = null;
  dialog.value = kind;
}
async function submit(): Promise<void> {
  busy.value = true;
  failed.value = null;
  try {
    const why = reason.value.trim();
    if (dialog.value === 'stop' || dialog.value === 'resume') await api.setRemediationControl(props.org, dialog.value, why);
    if (dialog.value === 'policy' && policy.value) await api.setRemediationPolicy(props.org, policy.value.version, { ...rules, approval_hours: Number(rules.approval_hours) });
    if (dialog.value === 'exception') await api.requestException(props.org, { ...ask, package: ask.package.trim(), version: ask.version.trim(), expires_in_days: Number(ask.expires_in_days), reason: why }, key);
    dialog.value = null;
    await load();
  } catch (e) { failed.value = e; key = newIdempotencyKey(); } finally { busy.value = false; }
}
async function decide(e: PolicyException, decision: 'approved' | 'rejected' | 'revoked'): Promise<void> {
  error.value = null;
  try { await api.decideException(props.org, e.id, decision); await exceptions.reload(); } catch (x) { error.value = x; }
}
const mine = (e: PolicyException): boolean => e.requested_by === session.identity?.user.email;
const required = (v: string): boolean | string => (dialog.value === 'exception' ? v.trim().length >= 10 || t('correctionRules.longReason') : v.trim().length >= 3 || t('common.required'));
const TITLES = { stop: 'stop', resume: 'resume', policy: 'edit', exception: 'ask' } as const;
</script>

<template>
  <h1>{{ t('correctionRules.title') }}</h1>
  <p>{{ t('correctionRules.help') }}</p>
  <ErrorBanner :error="error ?? exceptions.error.value" :retry="load" />

  <template v-if="control">
    <h2>{{ t('correctionRules.stopTitle') }}</h2>
    <q-banner bordered rounded :class="control.stopped ? 'bg-red-1' : 'bg-white'" data-testid="control">
      <strong v-if="control.scope === 'installation'">{{ t('correctionRules.stoppedInstallation', { date: dateTime(control.changed_at) }) }}</strong>
      <strong v-else-if="control.stopped">{{ t('correctionRules.stoppedOrg', { by: control.changed_by ?? '—', date: dateTime(control.changed_at) }) }}</strong>
      <template v-else>{{ t('correctionRules.running') }}</template>
      <div v-if="control.stopped && control.reason">{{ t('common.reason') }} : {{ control.reason }}</div>
      <template #action>
        <q-btn v-if="!control.stopped && session.can('prepareRemediations')" outline no-caps color="negative" :label="t('correctionRules.stop')" @click="open('stop')" />
        <q-btn v-if="control.scope === 'organization' && session.can('governRemediations')" outline no-caps color="primary" :label="t('correctionRules.resume')" @click="open('resume')" />
      </template>
    </q-banner>
  </template>

  <template v-if="policy">
    <div class="row items-center justify-between"><h2>{{ t('correctionRules.policy') }}</h2><q-btn v-if="session.can('governRemediations')" flat no-caps color="primary" :label="t('correctionRules.edit')" @click="open('policy')" /></div>
    <dl class="facts" data-testid="policy">
      <dt>{{ t('correctionRules.version', { n: policy.version }) }}</dt><dd>{{ policy.author ? `${policy.author}, ${dateTime(policy.created_at)}` : t('correctionRules.byDefault') }}</dd>
      <dt>{{ t('correctionRules.major') }}</dt><dd>{{ t(policy.rules.allow_major ? 'correctionRules.allowed' : 'correctionRules.forbidden') }}</dd>
      <dt>{{ t('correctionRules.introduced') }}</dt><dd>{{ policy.rules.max_introduced_severity === 'none' ? t('correctionRules.none') : t(`severity.${policy.rules.max_introduced_severity}`) }}</dd>
      <dt>{{ t('correctionRules.scripts') }}</dt><dd>{{ t(policy.rules.allow_install_scripts ? 'correctionRules.allowed' : 'correctionRules.forbidden') }}</dd>
      <dt>{{ t('correctionRules.second') }}</dt><dd>{{ t(`correctionRules.secondPerson.${policy.rules.second_person}`) }}</dd>
      <dt>{{ t('correctionRules.hours') }}</dt><dd>{{ t('correctionRules.hoursValue', { n: policy.rules.approval_hours }, policy.rules.approval_hours) }}</dd>
    </dl>
  </template>

  <div class="row items-center justify-between"><h2>{{ t('correctionRules.exceptions') }}</h2><q-btn v-if="session.can('prepareRemediations')" flat no-caps color="primary" :label="t('correctionRules.ask')" @click="open('exception')" /></div>
  <p>{{ t('correctionRules.exceptionsHelp') }}</p>
  <p v-if="!exceptions.loading.value && !exceptions.items.value.length">{{ t('correctionRules.empty') }}</p>
  <q-markup-table v-else-if="exceptions.items.value.length" flat bordered wrap-cells data-testid="exceptions">
    <thead><tr><th class="text-left">{{ t('correctionRules.rule') }}</th><th class="text-left">{{ t('correctionRules.package') }}</th><th class="text-left">{{ t('common.reason') }}</th><th class="text-left">{{ t('correctionRules.requestedBy') }}</th><th class="text-left">{{ t('common.status') }}</th><th class="text-left">{{ t('correctionRules.until') }}</th><th /></tr></thead>
    <tbody>
      <tr v-for="e in exceptions.items.value" :key="e.id">
        <td>{{ t(`correctionRules.ruleName.${e.rule}`) }}</td><td class="mono">{{ e.package }} {{ e.version }}</td><td>{{ e.reason }}</td><td>{{ e.requested_by }}</td>
        <td><StatusChip :status="e.status" :label="t(`correctionRules.exceptionStatus.${e.status}`)" /><div v-if="e.decided_by" class="text-caption">{{ e.decided_by }}</div></td><td>{{ dateTime(e.expires_at) }}</td>
        <td class="text-right">
<template v-if="session.can('governRemediations')">
          <template v-if="e.status === 'requested'"><q-btn v-if="!mine(e)" flat dense no-caps color="primary" :label="t('correctionRules.accept')" @click="decide(e, 'approved')" /><q-btn flat dense no-caps color="negative" :label="t('correctionRules.refuse')" @click="decide(e, 'rejected')" /></template>
          <q-btn v-if="e.status === 'approved'" flat dense no-caps color="negative" :label="t('correctionRules.revoke')" @click="decide(e, 'revoked')" />
        </template>
</td>
      </tr>
    </tbody>
  </q-markup-table>
  <q-btn v-if="exceptions.cursor.value" flat no-caps :label="t('common.more')" @click="exceptions.more" />

  <q-dialog v-model="isOpen">
    <q-card style="width: 560px">
      <q-form v-if="dialog" @submit="submit">
        <q-card-section class="text-h6">{{ t(`correctionRules.${TITLES[dialog]}`) }}</q-card-section>
        <q-card-section class="q-gutter-sm">
          <ErrorBanner :error="failed" />
          <p v-if="dialog === 'stop' || dialog === 'resume'">{{ t(`correctionRules.${dialog}Confirm`) }}</p>
          <template v-if="dialog === 'policy'">
            <p>{{ t('correctionRules.changeWarning') }}</p>
            <q-checkbox v-model="rules.allow_major" :label="t('correctionRules.majorAllow')" />
            <q-checkbox v-model="rules.allow_install_scripts" :label="t('correctionRules.scriptsAllow')" />
            <q-select v-model="rules.max_introduced_severity" outlined emit-value map-options :label="t('correctionRules.introduced')" :options="(['none', 'low', 'medium'] as const).map((value) => ({ value, label: value === 'none' ? t('correctionRules.none') : t(`severity.${value}`) }))" />
            <q-select v-model="rules.second_person" outlined emit-value map-options :label="t('correctionRules.second')" :options="(['always', 'risky', 'never'] as const).map((value) => ({ value, label: t(`correctionRules.secondPerson.${value}`) }))" />
            <q-input v-model="rules.approval_hours" outlined type="number" min="1" max="720" :label="t('correctionRules.hours')" :rules="[(v: number) => (Number(v) >= 1 && Number(v) <= 720) || '1-720']" />
          </template>
          <template v-if="dialog === 'exception'">
            <q-select v-model="ask.rule" outlined emit-value map-options :label="t('correctionRules.rule')" :options="(['recent_version', 'introduced_vulnerability', 'install_script'] as const).map((value) => ({ value, label: t(`correctionRules.ruleName.${value}`) }))" />
            <q-select v-model="ask.ecosystem" outlined :label="t('correctionRules.ecosystem')" :options="['npm', 'composer']" />
            <q-input v-model="ask.package" outlined maxlength="214" :label="t('correctionRules.package')" :rules="[(v: string) => !!v.trim() || t('common.required')]" />
            <q-input v-model="ask.version" outlined maxlength="64" :label="t('correctionRules.packageVersion')" :rules="[(v: string) => !!v.trim() || t('common.required')]" />
            <q-input v-model="ask.expires_in_days" outlined type="number" min="1" max="30" :label="t('correctionRules.days')" :rules="[(v: number) => (Number(v) >= 1 && Number(v) <= 30) || '1-30']" />
          </template>
          <q-input v-if="dialog !== 'policy'" v-model="reason" outlined maxlength="500" :label="t('common.reason')" :rules="[required]" />
        </q-card-section>
        <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.close')" /><q-btn unelevated no-caps type="submit" :color="dialog === 'stop' ? 'negative' : 'primary'" :loading="busy" :label="t(dialog === 'policy' ? 'correctionRules.save' : `correctionRules.${TITLES[dialog]}`)" /></q-card-actions>
      </q-form>
    </q-card>
  </q-dialog>
</template>
