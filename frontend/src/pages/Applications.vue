<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRouter } from 'vue-router';
import AssessmentState from '../components/AssessmentState.vue';
import ErrorBanner from '../components/ErrorBanner.vue';
import StatusChip from '../components/StatusChip.vue';
import { api, newIdempotencyKey, type Application } from '../services/api';
import { usePagedList } from '../services/list';
import { useSession } from '../stores/session';

const props = defineProps<{ org: string }>();
const { t } = useI18n();
const router = useRouter();
const session = useSession();
const search = ref('');
const list = usePagedList((cursor) => api.applications(props.org, { cursor, q: search.value.trim() }));
onMounted(list.reload);

const dialog = ref(false);
const busy = ref(false);
const formError = ref<unknown>(null);
const form = reactive<Pick<Application, 'slug' | 'name' | 'criticality' | 'exposure'>>({ slug: '', name: '', criticality: 'medium', exposure: 'unknown' });
let key = '';
function open(): void {
  Object.assign(form, { slug: '', name: '', criticality: 'medium', exposure: 'unknown' });
  key = newIdempotencyKey();
  formError.value = null;
  dialog.value = true;
}
async function create(): Promise<void> {
  busy.value = true;
  formError.value = null;
  try {
    const created = await api.createApplication(props.org, { ...form }, key);
    await router.push({ name: 'application', params: { org: props.org, id: created.id } });
  } catch (e) {
    formError.value = e;
    key = newIdempotencyKey();
  } finally {
    busy.value = false;
  }
}
const options = (group: 'criticality' | 'exposure', values: string[]) => values.map((value) => ({ value, label: t(`${group}.${value}`) }));
</script>

<template>
  <div class="row items-center justify-between q-mb-md">
    <h1 class="q-mb-none">{{ t('applications.title') }}</h1>
    <q-btn v-if="session.can('writeApplications')" color="primary" no-caps unelevated :label="t('applications.new')" @click="open" />
  </div>
  <q-input v-model="search" outlined dense debounce="300" maxlength="100" class="bg-white q-mb-md" :label="t('common.search')" @update:model-value="list.reload" />
  <ErrorBanner :error="list.error.value" :retry="list.reload" />
  <p v-if="!list.loading.value && !list.error.value && list.items.value.length === 0">{{ search ? t('common.empty') : t('applications.empty') }}</p>
  <q-markup-table v-else-if="list.items.value.length" flat bordered>
    <thead><tr><th class="text-left">{{ t('common.name') }}</th><th class="text-left">{{ t('applications.criticality') }}</th><th class="text-left">{{ t('applications.exposure') }}</th><th class="text-left">{{ t('applications.source') }}</th><th class="text-left">{{ t('applications.compliance') }}</th></tr></thead>
    <tbody>
      <tr v-for="a in list.items.value" :key="a.id">
        <td><router-link :to="{ name: 'application', params: { org, id: a.id } }">{{ a.name }}</router-link></td>
        <td>{{ t(`criticality.${a.criticality}`) }}</td><td>{{ t(`exposure.${a.exposure}`) }}</td><td><AssessmentState :value="a.source" /></td><td><StatusChip :status="a.compliance" :label="t(`compliance.${a.compliance}`)" /></td>
      </tr>
    </tbody>
  </q-markup-table>
  <q-btn v-if="list.cursor.value" flat no-caps class="q-mt-sm" :loading="list.loading.value" :label="t('common.more')" @click="list.more" />

  <q-dialog v-model="dialog">
    <q-card style="width: 420px">
      <q-form @submit="create">
        <q-card-section class="text-h6">{{ t('applications.new') }}</q-card-section>
        <q-card-section class="q-gutter-sm">
          <ErrorBanner :error="formError" />
          <q-input v-model="form.name" outlined maxlength="200" :label="t('common.name')" :rules="[(v: string) => !!v.trim() || t('common.required')]" />
          <q-input v-model="form.slug" outlined maxlength="63" :label="t('common.slug')" :hint="t('applications.slugHint')" :rules="[(v: string) => /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(v) || t('applications.slugHint')]" />
          <q-select v-model="form.criticality" outlined emit-value map-options :options="options('criticality', ['low', 'medium', 'high', 'critical'])" :label="t('applications.criticality')" />
          <q-select v-model="form.exposure" outlined emit-value map-options :options="options('exposure', ['unknown', 'internal', 'public'])" :label="t('applications.exposure')" />
        </q-card-section>
        <q-card-actions align="right"><q-btn v-close-popup flat no-caps :label="t('common.cancel')" /><q-btn color="primary" unelevated no-caps type="submit" :loading="busy" :label="t('common.create')" /></q-card-actions>
      </q-form>
    </q-card>
  </q-dialog>
</template>
