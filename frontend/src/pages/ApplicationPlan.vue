<script setup lang="ts">
import { computed, onMounted, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ActionCard from '../components/ActionCard.vue';
import ApplicationTabs from '../components/ApplicationTabs.vue';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { useActionText } from '../services/actions';
import { api, type Application, type MaintenancePlan } from '../services/api';
import { dateTime, day } from '../services/format';
import { useLabels } from '../services/labels';
import { usePolling } from '../services/poll';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const labels = useLabels();
const text = useActionText();
const application = ref<Application | null>(null);
const plan = ref<MaintenancePlan | null>(null);
const error = ref<unknown>(null);
async function load(): Promise<void> {
  error.value = null;
  try { [application.value, plan.value] = await Promise.all([api.application(props.org, props.id), api.plan(props.org, props.id)]); } catch (e) { error.value = e; }
}
// Le plan est calculé en tâche de fond : on attend seulement le premier calcul.
const polling = usePolling(async () => { plan.value = await api.plan(props.org, props.id); return plan.value.computed_at === null; });
onMounted(async () => { await load(); if (plan.value?.computed_at === null) polling.start(); });

const HORIZONS = ['now', 'soon', 'later'] as const;
const EMPTY = { now: 'noneNow', soon: 'noneSoon', later: 'noneLater' } as const;
const actions = computed(() => Object.fromEntries(HORIZONS.map((h) => [h, (plan.value?.actions ?? []).filter((a) => a.horizon === h)])) as Record<(typeof HORIZONS)[number], MaintenancePlan['actions']>);
// Une lacune passe toujours avant une bonne nouvelle.
const headline = computed(() => {
  const s = plan.value?.summary;
  if (!s || plan.value?.computed_at === null) return { status: 'unknown', text: t('plan.neverComputed') };
  if (s.now) return { status: 'now', text: t('plan.headlineNow', { n: s.now }, s.now) };
  if (s.not_evaluated) return { status: 'unknown', text: t('plan.headlineGaps', { n: s.not_evaluated }, s.not_evaluated) };
  if (s.soon) return { status: 'soon', text: t('plan.headlineSoon', { n: s.soon }, s.soon) };
  return { status: 'unknown', text: t('plan.headlineNone') };
});
type Place = MaintenancePlan['environments'][number];
const services = computed(() => (plan.value?.environments ?? []).flatMap((e): { e: Place; service: Place['services'][number] | null }[] => (e.services.length ? e.services.map((service) => ({ e, service })) : [{ e, service: null }])));
const comparison = (v: boolean | null): string => t(v === null ? 'plan.cannotCompare' : v ? 'plan.sameAsCode' : 'plan.differs');
</script>

<template>
  <ErrorBanner :error="error" :retry="load" />
  <template v-if="application && plan">
    <h1>{{ application.name }}</h1>
    <ApplicationTabs :id="id" :org="org" />
    <q-banner class="bg-white q-mb-md" bordered rounded data-testid="headline">
      <div class="text-h6"><StatusChip class="headline" :status="headline.status" :label="headline.text" /></div>
      <div>{{ t('plan.headlineNote') }}</div>
      <div v-if="plan.computed_at" class="text-caption">{{ t('plan.computedAt', { date: dateTime(plan.computed_at) }) }}</div>
    </q-banner>
    <div class="row q-col-gutter-sm q-mb-md" data-testid="summary">
      <div v-for="h in HORIZONS" :key="h" class="col-6 col-md-3"><a class="count" :href="`#${h}`"><span>{{ plan.summary[h] }}</span>{{ t(`plan.${h}`) }}</a></div>
      <div class="col-6 col-md-3"><a class="count" href="#gaps"><span>{{ plan.summary.not_evaluated }}</span>{{ t('plan.notEvaluated') }}</a></div>
    </div>

    <section v-for="h in HORIZONS" :id="h" :key="h" :data-testid="`horizon-${h}`">
      <h2>{{ t(`plan.${h}`) }}</h2>
      <p class="text-grey-8">{{ t(`plan.${h}Help`) }}</p>
      <p v-if="!actions[h].length">{{ t(`plan.${EMPTY[h]}`) }}</p>
      <ActionCard v-for="a in actions[h]" :key="a.id" :org="org" :action="a" />
    </section>

    <section id="gaps" data-testid="gaps">
      <h2>{{ t('plan.gaps') }}</h2>
      <p class="text-grey-8">{{ t('plan.gapsHelp') }}</p>
      <p v-if="!plan.not_evaluated.length">{{ t('plan.noGap') }}</p>
      <q-list v-else bordered separator class="bg-white">
        <q-item v-for="(g, i) in plan.not_evaluated" :key="i"><q-item-section><q-item-label><StatusChip status="unknown" label="" />{{ labels.gap(g) }}</q-item-label><q-item-label v-if="g.place" caption>{{ g.place }}</q-item-label></q-item-section></q-item>
      </q-list>
    </section>

    <section data-testid="support">
      <h2>{{ t('plan.support') }}</h2>
      <p class="text-grey-8">{{ t('plan.supportHelp') }}</p>
      <p v-if="!plan.support.length">{{ t('plan.supportEmpty') }}</p>
      <q-markup-table v-else flat bordered>
        <thead><tr><th class="text-left">{{ t('plan.product') }}</th><th class="text-left">{{ t('common.status') }}</th><th class="text-left">{{ t('plan.until') }}</th><th class="text-left">{{ t('plan.latest') }}</th><th class="text-left">{{ t('plan.usedIn') }}</th></tr></thead>
        <tbody>
          <tr v-for="s in plan.support" :key="`${s.product}:${s.version}`">
            <td>{{ s.label }} <span class="mono">{{ s.version }}</span></td>
            <td><StatusChip :status="s.state" :label="t(`supportState.${s.state}`)" /><div v-if="s.reason" class="text-caption">{{ labels.limit(s.reason) }}</div></td>
            <td>{{ day(s.eol_at) }}<div v-if="s.estimated" class="text-caption">{{ t('plan.estimated') }}</div></td><td class="mono">{{ s.latest ?? t('common.none') }}</td><td>{{ s.places.join(', ') }}</td>
          </tr>
        </tbody>
      </q-markup-table>
      <div v-if="plan.support[0]?.catalogue_updated_at" class="text-caption">{{ t('plan.catalogueAt', { date: dateTime(plan.support[0].catalogue_updated_at) }) }}</div>
    </section>

    <section data-testid="used-versions">
      <h2>{{ t('plan.used') }}</h2>
      <p class="text-grey-8">{{ t('plan.usedHelp') }}</p>
      <q-markup-table flat bordered>
        <thead><tr><th class="text-left">{{ t('plan.place') }}</th><th class="text-left">{{ t('plan.version') }}</th><th class="text-left">{{ t('plan.known') }}</th><th class="text-left">{{ t('plan.evaluated') }}</th></tr></thead>
        <tbody>
          <tr v-for="s in plan.sources" :key="s.resource_id">
            <td>{{ t('plan.inCode', { name: s.name }) }}</td><td class="mono">{{ s.commit?.slice(0, 12) ?? t('common.none') }}</td><td>{{ s.commit ? t('plan.scanned') : t('common.none') }}</td><td><StatusChip :status="s.state" :label="t(`assessment.${s.state}`)" /></td>
          </tr>
          <tr v-for="({ e, service }, i) in services" :key="i">
            <td>{{ t(`environmentKind.${e.kind}`) }} ({{ e.slug }}{{ service ? ` / ${service.component}` : '' }})</td>
            <template v-if="service">
              <td>{{ service.version }} <span class="mono">{{ service.reference.replace('sha256:', '').slice(0, 12) }}</span><div class="text-caption">{{ t(`versions.${service.subject}`) }}, {{ comparison(service.matches_source) }}</div></td>
              <td>{{ t(`evidenceState.${service.evidence}`) }}<div class="text-caption">{{ dateTime(service.deployed_at) }}</div></td>
              <td><StatusChip :status="service.state" :label="t(`evaluationState.${service.state}`)" /></td>
            </template>
            <td v-else colspan="3"><StatusChip status="unknown" :label="t('plan.unknownVersion')" /></td>
          </tr>
        </tbody>
      </q-markup-table>
    </section>

    <section v-if="plan.completed.length" data-testid="completed">
      <h2>{{ t('plan.completed') }}</h2>
      <q-list bordered separator class="bg-white"><q-item v-for="a in plan.completed" :key="a.id" :to="{ name: 'action', params: { org, id: a.id } }"><q-item-section>{{ text.title(a) }}</q-item-section><q-item-section side>{{ t('plan.completedOn', { date: dateTime(a.completed_at) }) }}</q-item-section></q-item></q-list>
    </section>
  </template>
</template>
