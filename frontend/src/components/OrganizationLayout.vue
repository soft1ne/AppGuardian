<script setup lang="ts">
import { computed, ref } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRouter } from 'vue-router';
import { useSession } from '../stores/session';

defineProps<{ org: string }>();
const { t } = useI18n();
const session = useSession();
const router = useRouter();
const drawer = ref(true);
const links = computed(() => [
  { name: 'overview', icon: 'dashboard', label: t('nav.overview'), show: true },
  { name: 'applications', icon: 'apps', label: t('nav.applications'), show: true },
  { name: 'alerts', icon: 'notifications', label: t('nav.alerts'), show: true },
  { name: 'corrections', icon: 'build', label: t('nav.corrections'), show: true },
  { name: 'findings', icon: 'report', label: t('nav.findings'), show: true },
  { name: 'connections', icon: 'link', label: t('nav.connections'), show: session.can('readInfrastructure') },
  { name: 'ci', icon: 'sync_alt', label: t('nav.ci'), show: session.can('readInfrastructure') },
  { name: 'agents', icon: 'dns', label: t('nav.agents'), show: session.can('readInfrastructure') },
  { name: 'jobs', icon: 'assignment', label: t('nav.jobs'), show: true },
].filter((link) => link.show));
const organizations = computed(() => session.identity?.organizations ?? []);
async function logout(): Promise<void> {
  await session.logout();
  await router.push({ name: 'login' });
}
</script>

<template>
  <q-layout view="hHh Lpr lff">
    <q-header class="bg-primary">
      <q-toolbar>
        <q-btn flat round icon="menu" :aria-label="t('nav.menu')" @click="drawer = !drawer" />
        <q-toolbar-title>AppGuardian</q-toolbar-title>
        <q-btn-dropdown flat no-caps :label="session.organization?.name ?? ''" :aria-label="t('nav.organization')">
          <q-list>
            <q-item v-for="o in organizations" :key="o.id" v-close-popup clickable :to="{ name: 'overview', params: { org: o.id } }">
              <q-item-section>{{ o.name }}</q-item-section>
            </q-item>
            <q-separator />
            <q-item v-close-popup clickable @click="logout">
              <q-item-section>
                <q-item-label>{{ t('nav.logout') }}</q-item-label>
                <q-item-label caption>{{ session.identity?.user.email }}</q-item-label>
              </q-item-section>
            </q-item>
          </q-list>
        </q-btn-dropdown>
      </q-toolbar>
    </q-header>
    <q-drawer v-model="drawer" show-if-above bordered :width="220">
      <q-list padding tag="nav">
        <q-item v-for="link in links" :key="link.name" clickable :to="{ name: link.name, params: { org } }">
          <q-item-section avatar><q-icon :name="link.icon" /></q-item-section>
          <q-item-section>{{ link.label }}</q-item-section>
        </q-item>
      </q-list>
    </q-drawer>
    <q-page-container>
      <!-- La clé recrée la page au changement d'organisation : aucune donnée du tenant précédent ne reste affichée. -->
      <router-view :key="org" v-slot="{ Component }"><q-page class="page"><component :is="Component" /></q-page></router-view>
    </q-page-container>
  </q-layout>
</template>
