<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ErrorBanner from '../components/ErrorBanner.vue';
import { api, type Application, type Environment } from '../services/api';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const application = ref<Application | null>(null);
const environments = ref<Environment[]>([]);
const error = ref<unknown>(null);
async function load(): Promise<void> {
  error.value = null;
  try {
    [application.value, { data: environments.value }] = await Promise.all([api.application(props.org, props.id), api.environments(props.org, props.id)]);
  } catch (e) { error.value = e; }
}
onMounted(load);
</script>

<template>
  <ErrorBanner :error="error" :retry="load" />
  <template v-if="application">
    <h1>{{ application.name }} <span v-if="application.archived_at" class="text-grey-8 text-body1">({{ t('applications.archived') }})</span></h1>
    <dl class="facts">
      <dt>{{ t('common.slug') }}</dt><dd class="mono">{{ application.slug }}</dd>
      <dt>{{ t('applications.criticality') }}</dt><dd>{{ t(`criticality.${application.criticality}`) }}</dd>
      <dt>{{ t('applications.exposure') }}</dt><dd>{{ t(`exposure.${application.exposure}`) }}</dd>
    </dl>
    <h2>{{ t('applications.evidence') }}</h2>
    <!-- Source, build et runtime restent séparés (invariant 10). Aucune preuve n'existe avant la phase 3. -->
    <div class="row q-col-gutter-md">
      <div v-for="scope in (['source', 'build', 'runtime'] as const)" :key="scope" class="col-12 col-sm-4">
        <q-card flat bordered :data-testid="`scope-${scope}`"><q-card-section><strong>{{ t(`applications.${scope}`) }}</strong><div class="text-grey-8">{{ scope === 'runtime' ? t('applications.notObserved') : t('applications.notEvaluated') }}</div></q-card-section></q-card>
      </div>
    </div>
    <h2>{{ t('applications.environments') }}</h2>
    <p v-if="environments.length === 0">{{ t('common.empty') }}</p>
    <q-list v-else bordered separator class="bg-white"><q-item v-for="e in environments" :key="e.id"><q-item-section>{{ e.slug }}</q-item-section><q-item-section side>{{ e.kind }}</q-item-section></q-item></q-list>
  </template>
</template>
