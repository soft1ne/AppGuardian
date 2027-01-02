<script setup lang="ts">
import { useI18n } from 'vue-i18n';
import { useActionText } from '../services/actions';
import type { MaintenanceAction } from '../services/api';
import { useLabels } from '../services/labels';
import SeverityLabel from './SeverityLabel.vue';

defineProps<{ org: string; action: MaintenanceAction }>();
const { t } = useI18n();
const labels = useLabels();
const text = useActionText();
const PROBLEMS = ['upgrade_package', 'upgrade_system', 'redeploy'];
</script>

<template>
  <q-card flat bordered class="q-mb-sm" data-testid="action">
    <q-card-section>
      <div class="row items-baseline justify-between q-col-gutter-sm">
        <strong class="col-12 col-sm">{{ text.title(action) }}</strong>
        <div v-if="PROBLEMS.includes(action.kind)" class="col-auto text-caption"><SeverityLabel :severity="action.severity" /> · {{ t('plan.problems', { n: action.vulnerabilities }, action.vulnerabilities) }}</div>
      </div>
      <p class="q-my-sm">{{ text.advice(action) }}</p>
      <dl class="facts">
        <dt>{{ t('plan.why') }}</dt><dd>{{ action.rules.map(labels.rule).join(' ') }}</dd>
        <template v-if="action.places.length"><dt>{{ t('plan.where') }}</dt><dd><div v-for="(p, i) in action.places.slice(0, 4)" :key="i">{{ text.place(p) }}</div><div v-if="action.places.length > 4">+ {{ action.places.length - 4 }}</div></dd></template>
        <template v-if="action.limits.length"><dt>{{ t('plan.limits') }}</dt><dd><div v-for="l in action.limits" :key="l">{{ labels.limit(l) }}</div></dd></template>
      </dl>
      <router-link class="inline-block q-mt-sm" :to="{ name: 'action', params: { org, id: action.id } }">{{ t('plan.details') }}</router-link>
    </q-card-section>
  </q-card>
</template>
