<script setup lang="ts">
import { useI18n } from 'vue-i18n';

defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const TABS = [['application', 'tab'], ['application-corrections', 'corrections'], ['application-versions', 'versions'], ['application-evidence', 'evidence']] as const;
</script>

<template>
  <q-tabs inline-label no-caps align="left" class="q-mb-md" active-color="primary" indicator-color="primary">
    <q-route-tab v-for="[name, label] in TABS" :key="name" exact :to="{ name, params: { org, id } }" :label="t(`plan.${label}`)" />
  </q-tabs>
</template>
