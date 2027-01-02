<script setup lang="ts">
import { onMounted, reactive } from 'vue';
import { useI18n } from 'vue-i18n';
import { api } from '../services/api';
import { usePagedList } from '../services/list';
import ErrorBanner from './ErrorBanner.vue';
import SeverityLabel from './SeverityLabel.vue';
import StatusChip from './StatusChip.vue';

const props = defineProps<{ org: string; applicationId?: string; initial?: { class?: string; severity?: string } }>();
const { t } = useI18n();
const filters = reactive({ class: props.initial?.class ?? '', severity: props.initial?.severity ?? '', status: 'open', q: '', fixable: false });
const list = usePagedList((cursor) => api.findings(props.org, { cursor, application_id: props.applicationId, class: filters.class, severity: filters.severity, status: filters.status, q: filters.q.trim(), fixable: filters.fixable ? 'true' : null }));
onMounted(list.reload);
defineExpose({ reload: list.reload });
const options = (group: string, all: string, values: string[]) => [{ value: '', label: t(`findings.${all}`) }, ...values.map((value) => ({ value, label: t(`${group}.${value}`) }))];
</script>

<template>
  <div class="row q-col-gutter-sm q-mb-sm items-center">
    <div class="col-12 col-sm-3"><q-input v-model="filters.q" outlined dense debounce="300" maxlength="100" class="bg-white" :label="t('common.search')" @update:model-value="list.reload" /></div>
    <div class="col-6 col-sm-2"><q-select v-model="filters.class" outlined dense emit-value map-options class="bg-white" :label="t('findings.class')" :options="options('findingClass', 'allClasses', ['cve', 'secret'])" @update:model-value="list.reload" /></div>
    <div class="col-6 col-sm-2"><q-select v-model="filters.severity" outlined dense emit-value map-options class="bg-white" :label="t('findings.severity')" :options="options('severity', 'allSeverities', ['critical', 'high', 'unknown', 'medium', 'low'])" @update:model-value="list.reload" /></div>
    <div class="col-6 col-sm-2"><q-select v-model="filters.status" outlined dense emit-value map-options class="bg-white" :label="t('common.status')" :options="options('findingStatus', 'allStatuses', ['open', 'resolved'])" @update:model-value="list.reload" /></div>
    <div class="col-6 col-sm-3"><q-checkbox v-model="filters.fixable" :label="t('findings.fixable')" @update:model-value="list.reload" /></div>
  </div>
  <ErrorBanner :error="list.error.value" :retry="list.reload" />
  <p v-if="!list.loading.value && !list.error.value && list.items.value.length === 0">{{ t('findings.empty') }}</p>
  <q-markup-table v-else-if="list.items.value.length" flat bordered data-testid="findings">
    <thead><tr><th class="text-left">{{ t('findings.severity') }}</th><th class="text-left">{{ t('findings.rule') }}</th><th class="text-left">{{ t('findings.component') }}</th><th class="text-left">{{ t('findings.fixed') }}</th><th class="text-left">{{ t('common.status') }}</th><th v-if="!applicationId" class="text-left">{{ t('findings.application') }}</th></tr></thead>
    <tbody>
      <tr v-for="f in list.items.value" :key="f.id">
        <td><SeverityLabel :severity="f.severity" /></td>
        <td><router-link :to="{ name: 'finding', params: { org, id: f.id } }">{{ f.rule_id }}</router-link><div class="text-caption">{{ f.title ?? t(`findingClass.${f.class}`) }}</div></td>
        <td><template v-if="f.component">{{ f.component.name }} <span class="mono">{{ f.component.version }}</span></template><div class="mono">{{ f.location }}{{ f.line ? `:${f.line}` : '' }}</div></td>
        <td><span v-if="f.fixed_versions.length" class="mono">{{ f.fixed_versions.join(', ') }}</span><template v-else>{{ f.class === 'cve' ? t('findings.noFix') : t('common.none') }}</template></td>
        <td><StatusChip :status="f.status" :label="t(`findingStatus.${f.status}`)" /><div v-if="f.last_state === 'unknown'" class="text-caption">{{ t('observation.unknown') }}</div></td>
        <td v-if="!applicationId"><router-link :to="{ name: 'application', params: { org, id: f.application_id } }">{{ f.application_name }}</router-link></td>
      </tr>
    </tbody>
  </q-markup-table>
  <q-btn v-if="list.cursor.value" flat no-caps class="q-mt-sm" :loading="list.loading.value" :label="t('common.more')" @click="list.more" />
</template>
