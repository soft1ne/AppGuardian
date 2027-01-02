<script setup lang="ts">
import { useI18n } from 'vue-i18n';
import type { Assessment } from '../services/api';
import { dateTime } from '../services/format';
import StatusChip from './StatusChip.vue';

defineProps<{ value: Assessment; help?: boolean }>();
const { t } = useI18n();
</script>

<template>
  <StatusChip :status="value.state" :label="t(`assessment.${value.state}`)" />
  <div v-if="help" class="text-caption text-grey-8">{{ t(`assessmentHelp.${value.state}`) }}</div>
  <div v-if="value.observed_at" class="text-caption">{{ t('applications.observedAt', { date: dateTime(value.observed_at) }) }}</div>
  <div v-if="help && value.knowledge_updated_at" class="text-caption">{{ t('applications.knowledgeAt', { date: dateTime(value.knowledge_updated_at) }) }}</div>
  <div v-if="value.last_scan_failed && value.state !== 'error'" class="text-caption text-negative">{{ t('applications.lastScanFailed') }}</div>
</template>
