<script setup lang="ts">
import { useI18n } from 'vue-i18n';
import type { Remediation } from '../services/api';
import { toneOf } from '../services/format';

defineProps<{ checks: Remediation['checks'] }>();
const { t } = useI18n();
const ICONS = { passed: 'check_circle', failed: 'cancel', unknown: 'help_outline', waived: 'warning', not_performed: 'report_problem' } as const;
const COLORS = { positive: 'positive', negative: 'negative', warning: 'warning', info: 'primary', neutral: 'grey-8' } as const;
/** « Non vérifié » se voit autant qu'un échec : ce n'est pas une bonne nouvelle. */
const tone = (state: Remediation['checks'][number]['state']) => (state === 'not_performed' ? 'warning' : toneOf(state));
</script>

<template>
  <q-list bordered separator class="bg-white" data-testid="checks">
    <q-item v-for="c in checks" :key="c.code" :data-check="c.code" :data-state="c.state">
      <q-item-section avatar><q-icon :name="ICONS[c.state]" :color="COLORS[tone(c.state)]" aria-hidden="true" /></q-item-section>
      <q-item-section><q-item-label>{{ t(`correctionCheck.title.${c.code}`) }}</q-item-label><q-item-label v-if="c.details.length" caption class="mono">{{ c.details.join(', ') }}</q-item-label></q-item-section>
      <q-item-section side><strong>{{ t(`correctionCheck.state.${c.state}`) }}</strong></q-item-section>
    </q-item>
  </q-list>
</template>
