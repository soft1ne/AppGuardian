<script setup lang="ts">
import { useI18n } from 'vue-i18n';
import { useRoute } from 'vue-router';
import FindingList from '../components/FindingList.vue';

defineProps<{ org: string }>();
const { t } = useI18n();
const { query } = useRoute();
const text = (value: unknown): string => (typeof value === 'string' ? value : '');
</script>

<template>
  <h1>{{ t('findings.title') }}</h1>
  <FindingList :org="org" :initial="{ class: text(query.class), severity: text(query.severity) }" />
</template>
