<script setup lang="ts">
import { onMounted, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import { api } from '../services/api';
import { usePagedList } from '../services/list';
import ErrorBanner from './ErrorBanner.vue';

const props = defineProps<{ org: string; applicationId: string; type: 'library' | 'platform' }>();
const { t } = useI18n();
const search = ref('');
const list = usePagedList((cursor) => api.components(props.org, props.applicationId, { cursor, type: props.type, q: search.value.trim() }));
onMounted(list.reload);
defineExpose({ reload: list.reload });
</script>

<template>
  <p v-if="type === 'platform'" class="text-grey-8">{{ t('components.eol') }}</p>
  <q-input v-else v-model="search" outlined dense debounce="300" maxlength="100" class="bg-white q-mb-sm" :label="t('common.search')" @update:model-value="list.reload" />
  <ErrorBanner :error="list.error.value" :retry="list.reload" />
  <p v-if="!list.loading.value && !list.error.value && list.items.value.length === 0">{{ t('components.empty') }}</p>
  <q-markup-table v-else-if="list.items.value.length" flat bordered :data-testid="`components-${type}`">
    <thead><tr><th class="text-left">{{ t('common.name') }}</th><th class="text-left">{{ t('components.version') }}</th><th class="text-left">{{ t('components.ecosystem') }}</th><th class="text-left">{{ t('components.locations') }}</th><th v-if="type === 'library'" class="text-right">{{ t('components.open') }}</th></tr></thead>
    <tbody>
      <tr v-for="c in list.items.value" :key="c.id">
        <td>{{ c.name }}</td><td class="mono">{{ c.version }}</td><td>{{ c.ecosystem }}</td><td class="mono">{{ c.locations.join(', ') || t('common.none') }}</td><td v-if="type === 'library'" class="text-right">{{ c.open_findings }}</td>
      </tr>
    </tbody>
  </q-markup-table>
  <q-btn v-if="list.cursor.value" flat no-caps class="q-mt-sm" :loading="list.loading.value" :label="t('common.more')" @click="list.more" />
</template>
