<script setup lang="ts">
import { computed, onMounted } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRouter } from 'vue-router';
import { useSession } from '../stores/session';

const { t } = useI18n();
const session = useSession();
const router = useRouter();
const organizations = computed(() => session.identity?.organizations ?? []);
onMounted(() => {
  const [only, ...others] = organizations.value;
  if (only && others.length === 0) void router.replace({ name: 'overview', params: { org: only.id } });
});
async function logout(): Promise<void> {
  await session.logout();
  await router.push({ name: 'login' });
}
</script>

<template>
  <div class="page">
    <h1>{{ t('nav.organization') }}</h1>
    <p v-if="organizations.length === 0">{{ t('common.empty') }}</p>
    <q-list v-else bordered separator class="bg-white">
      <q-item v-for="o in organizations" :key="o.id" clickable :to="{ name: 'overview', params: { org: o.id } }"><q-item-section>{{ o.name }}</q-item-section></q-item>
    </q-list>
    <q-btn flat no-caps class="q-mt-md" :label="t('nav.logout')" @click="logout" />
  </div>
</template>
