<script setup lang="ts">
import { useI18n } from 'vue-i18n';

defineProps<{ severity: 'critical' | 'high' | 'medium' | 'low' | 'unknown' }>();
const { t } = useI18n();
</script>

<template><span class="severity" :data-severity="severity">{{ t(`severity.${severity}`) }}</span></template>
