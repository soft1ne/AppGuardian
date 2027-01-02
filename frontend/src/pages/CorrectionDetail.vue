<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import CheckList from '../components/CheckList.vue';
import ErrorBanner from '../components/ErrorBanner.vue';
import SeverityLabel from '../components/SeverityLabel.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, newIdempotencyKey, type Remediation } from '../services/api';
import { correctionState, dateTime } from '../services/format';
import { useLabels } from '../services/labels';
import { usePolling } from '../services/poll';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const labels = useLabels();
const r = ref<Remediation | null>(null);
const error = ref<unknown>(null);
const WORKING = ['preparing', 'verifying', 'publishing'];
const polling = usePolling(async () => { r.value = await api.remediation(props.org, props.id); return WORKING.includes(r.value.status); });
async function load(): Promise<void> {
  error.value = null;
  try { r.value = await api.remediation(props.org, props.id); if (WORKING.includes(r.value.status)) polling.start(); } catch (e) { error.value = e; }
}
onMounted(load);

const can = (action: Remediation['allowed_actions'][number]): boolean => r.value?.allowed_actions.includes(action) ?? false;
const next = computed(() => (r.value === null ? '' : t(`correctionNext.${r.value.status === 'approved' && !can('publish') ? 'approvedDownload' : r.value.status}`)));
// Étapes franchies. « En ligne » ne l'est que si la version corrigée a été vue en production.
const STEPS = ['prepared', 'verified', 'approved', 'proposed', 'online'] as const;
const REACHED: Partial<Record<Remediation['status'], number>> = { preparing: 0, verifying: 1, verified: 2, approved: 3, publishing: 3, published: 4, merged: 4, deployed: 5 };
const steps = computed(() => {
  const reached = r.value === null ? undefined : REACHED[r.value.status];
  return reached === undefined ? [] : STEPS.map((name, i) => ({ name, state: i < reached ? 'Done' : i === reached ? 'Current' : 'Todo' }));
});
const others = computed(() => (r.value?.changes ? r.value.changes.changed.filter((c) => c.name !== r.value?.package).length + r.value.changes.added.length + r.value.changes.removed.length : 0));
const missingProof = computed(() => r.value?.verdict === 'unknown');
const secondPerson = computed(() => r.value?.status === 'verified' && can('reject') && !can('approve'));

type Act = 'approve' | 'reject' | 'publish' | 'cancel';
const act = ref<Act | null>(null);
const isOpen = computed({ get: () => act.value !== null, set: (v) => { if (!v) act.value = null; } });
const comment = ref('');
const busy = ref(false);
const failed = ref<unknown>(null);
let key = '';
function ask(a: Act): void { act.value = a; comment.value = ''; failed.value = null; key = newIdempotencyKey(); }
async function confirm(): Promise<void> {
  const current = r.value;
  if (current === null) return;
  busy.value = true;
  failed.value = null;
  try {
    const text = comment.value.trim();
    if (act.value === 'approve') r.value = await api.decideRemediation(props.org, current, 'approved', text);
    if (act.value === 'reject') r.value = await api.decideRemediation(props.org, current, 'rejected', text);
    if (act.value === 'publish') r.value = await api.publishRemediation(props.org, current, key);
    if (act.value === 'cancel') r.value = await api.cancelRemediation(props.org, current.id, text);
    act.value = null;
    await load();
  } catch (e) { failed.value = e; key = newIdempotencyKey(); } finally { busy.value = false; }
}
async function revise(): Promise<void> {
  busy.value = true;
  error.value = null;
  try { r.value = await api.reviseRemediation(props.org, props.id, newIdempotencyKey()); polling.start(); } catch (e) { error.value = e; } finally { busy.value = false; }
}
</script>

<template>
  <ErrorBanner :error="error" :retry="load" />
  <template v-if="r">
    <router-link :to="{ name: 'action', params: { org, id: r.action_id } }">{{ t('correction.back') }}</router-link>
    <div class="row items-center q-gutter-sm q-mt-xs"><h1 class="q-mb-none">{{ t('correction.title', { name: r.package }) }}</h1><StatusChip :status="correctionState(r.status)" :label="t(`correctionStatus.${r.status}`)" /></div>
    <p>{{ t('correction.subtitle', { from: r.from.join(', '), to: r.to, repository: r.repository }) }}</p>

    <q-card flat bordered class="q-mb-md" data-testid="next">
      <q-card-section>
        <ol v-if="steps.length" class="steps" :aria-label="t('correction.steps')">
          <li v-for="s in steps" :key="s.name" :data-step="s.state">{{ t(`correction.step.${s.name}`) }} <span class="sr-only">({{ t(`correction.step${s.state}`) }})</span></li>
        </ol>
        <strong>{{ t('correction.next') }}</strong>
        <p class="q-mb-sm">{{ next }}</p>
        <p v-if="r.reason" class="q-mb-sm" data-testid="reason">{{ labels.correction(r.reason) }} <span v-if="r.reason_subject" class="mono">{{ t('correction.blockedSubject', { subject: r.reason_subject }) }}</span></p>
        <p v-if="missingProof" class="q-mb-sm">{{ t('correction.missingProof') }}</p>
        <p v-if="r.publication.uncertain" class="q-mb-sm" data-testid="uncertain">{{ t('correction.uncertain') }}</p>
        <p v-if="secondPerson" class="q-mb-sm">{{ t('correction.anotherPerson') }}</p>
        <p v-if="r.approval" class="q-mb-sm">{{ t(r.approval.decision === 'approved' ? 'correction.approvedBy' : 'correction.rejectedBy', { by: r.approval.by, date: dateTime(r.approval.at), until: dateTime(r.approval.expires_at) }) }} <strong v-if="r.approval.decision === 'approved' && !r.approval.valid">{{ t('correction.approvalInvalid') }}</strong></p>
        <div class="row q-gutter-sm">
          <q-btn v-if="r.review_url" unelevated no-caps color="primary" type="a" target="_blank" rel="noopener noreferrer" :href="r.review_url" :label="t('correction.open')" />
          <q-btn v-if="can('approve')" unelevated no-caps color="primary" :label="t('correction.approve')" @click="ask('approve')" />
          <q-btn v-if="can('publish')" unelevated no-caps color="primary" :label="t('correction.publish')" @click="ask('publish')" />
          <q-btn v-if="can('revise') && !['verified', 'approved'].includes(r.status)" unelevated no-caps color="primary" :loading="busy" :label="t('correction.revise')" @click="revise" />
          <q-btn v-if="can('download')" outline no-caps color="primary" type="a" :href="api.patchUrl(org, r.id)" :label="t('correction.download')" />
          <q-btn v-if="can('reject')" outline no-caps color="negative" :label="t('correction.reject')" @click="ask('reject')" />
          <q-btn v-if="can('cancel')" flat no-caps :label="t('correction.cancel')" @click="ask('cancel')" />
        </div>
      </q-card-section>
    </q-card>

    <q-banner class="bg-orange-1 q-mb-md" rounded data-testid="regression"><template #avatar><q-icon name="report_problem" color="warning" aria-hidden="true" /></template><strong>{{ t('correction.regression') }}</strong><div>{{ t(r.status === 'deployed' ? 'correction.regressionOnline' : 'correction.regressionText') }}</div></q-banner>

    <h2>{{ t('correction.problem') }}</h2>
    <p>{{ t('correction.problemText', { name: r.package, n: r.provenance.vulnerabilities.length }, r.provenance.vulnerabilities.length) }} {{ t('correction.urgency') }} : <SeverityLabel :severity="r.provenance.severity" />. {{ r.provenance.rules.map(labels.rule).join(' ') }}</p>

    <h2>{{ t('correction.change') }}</h2>
    <p>{{ t('correction.changeText', { name: r.package, from: r.from.join(', '), to: r.to }) }} <template v-if="r.changes">{{ t('correction.others', { n: others }, others) }}</template> {{ t('correction.filesOnly') }}</p>
    <p v-if="r.vulnerabilities">{{ t('correction.result', { fixed: r.vulnerabilities.fixed.length, remaining: r.vulnerabilities.remaining.length }, r.vulnerabilities.fixed.length) }}</p>
    <template v-if="r.risks.length || r.major"><strong>{{ t('correction.risksTitle') }}</strong><ul data-testid="risks"><li v-if="r.major">{{ t('correction.majorText') }}</li><li v-for="x in r.risks.filter((x) => x !== 'major_change')" :key="x">{{ t(`correction.risk.${x}`) }}</li></ul></template>

    <h2>{{ t('correction.checks') }}</h2>
    <p v-if="r.verdict === null">{{ t('correction.waiting') }}</p>
    <CheckList :checks="r.checks" />

    <template v-if="['verified', 'approved'].includes(r.status) && !r.publication.possible"><h2>{{ t('correction.onlyDownload') }}</h2><ul data-testid="obstacles"><li v-for="o in r.publication.obstacles" :key="o">{{ labels.obstacle(o) }}</li></ul></template>
    <template v-if="['merged', 'deployed'].includes(r.status)"><h2>{{ t('correction.deployment') }}</h2><p data-testid="deployment">{{ t(`correction.deploymentState.${r.deployment}`) }}</p></template>

    <q-expansion-item class="bg-white q-mt-lg" bordered :label="t('correction.expert')" :caption="t('correction.expertHelp')" data-testid="expert">
      <q-card>
<q-card-section>
        <dl class="facts">
          <dt>{{ t('correction.revision') }}</dt><dd>{{ r.revision }}</dd>
          <dt>{{ t('correction.base') }}</dt><dd class="mono">{{ r.base_commit }}</dd>
          <dt>{{ t('correction.target') }}</dt><dd class="mono">{{ r.target_ref }}</dd>
          <template v-if="r.content_digest"><dt>{{ t('correction.digest') }}</dt><dd class="mono">{{ r.content_digest }}</dd></template>
          <template v-if="r.context_digest"><dt>{{ t('correction.context') }}</dt><dd class="mono">{{ r.context_digest }}</dd></template>
          <template v-if="r.policy_version !== null"><dt>{{ t('correction.policy') }}</dt><dd>{{ r.policy_version }}</dd></template>
          <template v-if="r.files.length"><dt>{{ t('correction.files') }}</dt><dd class="mono"><div v-for="f in r.files" :key="f">{{ f }}</div></dd></template>
          <dt>{{ t('correction.provenance') }}</dt><dd><div class="mono">{{ r.provenance.commit }}</div><div>{{ t('correction.knowledge', { id: r.provenance.knowledge_bundle_id ?? '—', date: dateTime(r.provenance.knowledge_updated_at) }) }}</div><div v-for="v in r.provenance.vulnerabilities" :key="v.finding_id"><router-link :to="{ name: 'finding', params: { org, id: v.finding_id } }">{{ v.advisory }}</router-link> · <SeverityLabel :severity="v.severity" /> {{ v.title }}</div></dd>
          <template v-if="r.analysis"><dt>{{ t('correction.analysis') }}</dt><dd>{{ labels.completeness(r.analysis.state) }} · Trivy {{ r.analysis.scanner_version ?? '—' }} · {{ t('correction.knowledge', { id: r.analysis.knowledge_bundle_id ?? '—', date: dateTime(r.analysis.knowledge_updated_at) }) }}</dd></template>
          <template v-if="r.changes">
            <dt>{{ t('correction.changed') }}</dt><dd class="mono"><div v-for="c in r.changes.changed" :key="`${c.name}${c.from}`">{{ c.name }} {{ c.from }} → {{ c.to }}</div></dd>
            <template v-for="kind in (['added', 'removed'] as const)" :key="kind"><template v-if="r.changes[kind].length"><dt>{{ t(`correction.${kind}`) }}</dt><dd class="mono"><div v-for="c in r.changes[kind]" :key="`${c.name}${c.version}`">{{ c.name }} {{ c.version }}</div></dd></template></template>
          </template>
          <template v-if="r.vulnerabilities"><template v-for="kind in (['fixed', 'remaining', 'introduced'] as const)" :key="kind"><template v-if="r.vulnerabilities[kind].length"><dt>{{ t(`correction.${kind}`) }}</dt><dd><div v-for="v in r.vulnerabilities[kind]" :key="`${v.id}${v.package}${v.version}`"><span class="mono">{{ v.id }}</span> · {{ v.package }} {{ v.version }} · <SeverityLabel :severity="v.severity" /></div></dd></template></template></template>
          <template v-if="r.publication.branch"><dt>{{ t('correction.branch') }}</dt><dd class="mono">{{ r.publication.branch }}</dd><dt>{{ t('correction.branchCommit') }}</dt><dd class="mono">{{ r.publication.commit ?? '—' }}</dd><dt>{{ t('correction.requestNumber') }}</dt><dd>{{ r.publication.number ?? '—' }}</dd></template>
          <dt>{{ t('correction.history') }}</dt><dd><div v-for="h in r.history" :key="h.revision">{{ h.revision }} · {{ h.verdict ? t(`correction.verdict.${h.verdict}`) : t('correction.noVerdict') }} · <span class="mono">{{ h.base_commit.slice(0, 12) }}</span> · {{ dateTime(h.created_at) }}</div></dd>
        </dl>
      </q-card-section>
</q-card>
    </q-expansion-item>

    <q-dialog v-model="isOpen">
      <q-card style="width: 520px">
        <q-form v-if="act" @submit="confirm">
          <q-card-section class="text-h6">{{ t(`correction.${act}`) }}</q-card-section>
          <q-card-section class="q-gutter-sm">
            <ErrorBanner :error="failed" />
            <p>{{ t(`correction.${act}Confirm`, { repository: r.repository }) }}</p>
            <q-input v-if="act === 'cancel'" v-model="comment" outlined maxlength="500" :label="t('common.reason')" :rules="[(v: string) => v.trim().length >= 3 || t('common.required')]" />
            <q-input v-else-if="act !== 'publish'" v-model="comment" outlined maxlength="500" :label="t('correction.comment')" />
          </q-card-section>
          <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.close')" /><q-btn unelevated no-caps type="submit" :color="act === 'approve' || act === 'publish' ? 'primary' : 'negative'" :loading="busy" :label="t(`correction.${act}`)" /></q-card-actions>
        </q-form>
      </q-card>
    </q-dialog>
  </template>
</template>
