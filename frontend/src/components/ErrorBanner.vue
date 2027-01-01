<script setup lang="ts">
import { computed } from 'vue';
import { useI18n } from 'vue-i18n';
import { ApiError } from '../services/api';

const props = defineProps<{ error: unknown; retry?: () => void }>();
const { t, te } = useI18n();
const message = computed(() => {
  const code = props.error instanceof ApiError ? props.error.code : 'unknown';
  return te(`errors.${code}`) && code !== 'unknown' ? t(`errors.${code}`) : t('errors.unknown', { code });
});
const reference = computed(() => (props.error instanceof ApiError ? props.error.requestId : undefined));
</script>

<template>
  <q-banner v-if="error" class="bg-red-1 text-negative q-mb-md" role="alert" rounded>
    {{ message }}
    <div v-if="reference" class="text-caption">{{ t('errors.reference', { id: reference }) }}</div>
    <template v-if="retry" #action><q-btn flat :label="t('common.retry')" @click="retry" /></template>
  </q-banner>
</template>
