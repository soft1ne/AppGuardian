<script setup lang="ts">
import { computed } from 'vue';
import { toneOf } from '../services/format';

const props = defineProps<{ status: string; label: string }>();
const ICONS = { positive: 'check_circle', negative: 'error', warning: 'warning', info: 'sync', neutral: 'help_outline' } as const;
const COLORS = { positive: 'positive', negative: 'negative', warning: 'warning', info: 'primary', neutral: 'grey-8' } as const;
const tone = computed(() => toneOf(props.status));
</script>

<template>
  <span :class="`text-${COLORS[tone]} text-no-wrap`" :data-tone="tone"><q-icon :name="ICONS[tone]" size="18px" class="q-mr-xs" aria-hidden="true" />{{ label }}</span>
</template>
