<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import ApplicationTabs from '../components/ApplicationTabs.vue';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, type Application, type Pool, type PublicationSetting } from '../services/api';
import { correctionState, dateTime } from '../services/format';
import { usePagedList } from '../services/list';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string; id: string }>();
const { t } = useI18n();
const session = useSession();
const application = ref<Application | null>(null);
const settings = ref<PublicationSetting[]>([]);
const pools = ref<Pool[]>([]);
const error = ref<unknown>(null);
const list = usePagedList((cursor) => api.remediations(props.org, props.id, cursor));
async function load(): Promise<void> {
  error.value = null;
  try {
    [application.value] = await Promise.all([api.application(props.org, props.id), list.reload()]);
    if (session.can('readInfrastructure')) {
      const [resources, p] = await Promise.all([api.resources(props.org, props.id), api.pools(props.org)]);
      pools.value = p.data.filter((x) => x.allowed_job_types.includes('change.publish'));
      settings.value = await Promise.all(resources.data.map((x) => api.publication(props.org, x.id)));
    }
  } catch (e) { error.value = e; }
}
onMounted(load);

const target = ref<PublicationSetting | null>(null);
const isOpen = computed({ get: () => target.value !== null, set: (v) => { if (!v) target.value = null; } });
const form = reactive({ mode: 'download' as PublicationSetting['mode'], opening_effect: 'unknown' as PublicationSetting['opening_effect'], pool_id: '', accept: false });
const busy = ref(false);
const failed = ref<unknown>(null);
function edit(s: PublicationSetting): void {
  Object.assign(form, { mode: s.mode, opening_effect: s.opening_effect, pool_id: s.pool_id ?? pools.value[0]?.id ?? '', accept: s.unprotected_target_accepted_at !== null });
  failed.value = null;
  target.value = s;
}
const ready = computed(() => form.mode === 'download' || (form.opening_effect === 'none' && form.pool_id !== ''));
async function save(): Promise<void> {
  if (target.value === null) return;
  busy.value = true;
  failed.value = null;
  try {
    const draft = form.mode === 'draft';
    await api.setPublication(props.org, target.value.resource_id, { mode: form.mode, opening_effect: form.opening_effect, accept_unprotected_target: draft && form.accept, ...(draft ? { pool_id: form.pool_id } : {}) });
    target.value = null;
    await load();
  } catch (e) { failed.value = e; } finally { busy.value = false; }
}
</script>

<template>
  <h1>{{ application?.name ?? '' }}</h1>
  <ApplicationTabs :id="id" :org="org" />
  <ErrorBanner :error="error ?? list.error.value" :retry="load" />
  <h2>{{ t('correction.listTitle') }}</h2>
  <p v-if="!list.loading.value && !list.items.value.length">{{ t('correction.listEmpty') }}</p>
  <q-markup-table v-else-if="list.items.value.length" flat bordered data-testid="corrections">
    <thead><tr><th class="text-left">{{ t('correction.listPackage') }}</th><th class="text-left">{{ t('correction.listRepository') }}</th><th class="text-left">{{ t('common.status') }}</th><th class="text-left">{{ t('correction.listUpdated') }}</th></tr></thead>
    <tbody>
      <tr v-for="r in list.items.value" :key="r.id">
        <td><router-link :to="{ name: 'correction', params: { org, id: r.id } }">{{ r.package }} {{ r.from.join(', ') }} → {{ r.to }}</router-link></td><td>{{ r.repository }}</td><td><StatusChip :status="correctionState(r.status)" :label="t(`correctionStatus.${r.status}`)" /></td><td>{{ dateTime(r.updated_at) }}</td>
      </tr>
    </tbody>
  </q-markup-table>
  <q-btn v-if="list.cursor.value" flat no-caps :label="t('common.more')" @click="list.more" />

  <template v-if="session.can('readInfrastructure')">
    <h2>{{ t('publication.title') }}</h2>
    <p>{{ t('publication.help') }}</p>
    <p v-if="!settings.length">{{ t('publication.none') }}</p>
    <q-list v-else bordered separator class="bg-white" data-testid="publication">
      <q-item v-for="s in settings" :key="s.resource_id">
        <q-item-section>
          <q-item-label>{{ s.repository }}</q-item-label>
          <q-item-label caption>{{ t(`publication.mode.${s.mode}`) }}<template v-if="s.mode === 'draft'"> · {{ t('publication.ready', { n: s.publishers_ready }, s.publishers_ready) }}</template></q-item-label>
          <q-item-label v-if="s.unprotected_target_accepted_at" caption>{{ t('publication.accepted', { by: s.unprotected_target_accepted_by, date: dateTime(s.unprotected_target_accepted_at) }) }}</q-item-label>
        </q-item-section>
        <q-item-section v-if="session.can('manageInfrastructure')" side><q-btn flat no-caps color="primary" :label="t('publication.edit')" @click="edit(s)" /></q-item-section>
      </q-item>
    </q-list>
  </template>

  <q-dialog v-model="isOpen">
    <q-card style="width: 560px">
      <q-form @submit="save">
        <q-card-section class="text-h6">{{ target?.repository }}</q-card-section>
        <q-card-section class="q-gutter-sm">
          <ErrorBanner :error="failed" />
          <strong>{{ t('publication.modeLabel') }}</strong>
          <q-option-group v-model="form.mode" :options="(['download', 'draft'] as const).map((value) => ({ value, label: t(`publication.mode.${value}`) }))" />
          <strong>{{ t('publication.effectLabel') }}</strong>
          <q-option-group v-model="form.opening_effect" :options="(['unknown', 'none', 'deploys'] as const).map((value) => ({ value, label: t(`publication.effect.${value}`) }))" />
          <template v-if="form.mode === 'draft'">
            <p v-if="!pools.length">{{ t('publication.noPool') }}</p>
            <q-select v-else v-model="form.pool_id" outlined emit-value map-options :label="t('publication.pool')" :options="pools.map((p) => ({ value: p.id, label: p.name }))" />
            <q-checkbox v-model="form.accept" :label="t('publication.unprotected')" />
            <p class="text-caption">{{ t('publication.unprotectedHelp') }}</p>
          </template>
        </q-card-section>
        <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.cancel')" /><q-btn unelevated no-caps color="primary" type="submit" :disable="!ready" :loading="busy" :label="t('correctionRules.save')" /></q-card-actions>
      </q-form>
    </q-card>
  </q-dialog>
</template>
