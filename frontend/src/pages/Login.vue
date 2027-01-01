<script setup lang="ts">
import { ref } from 'vue';
import { useI18n } from 'vue-i18n';
import { useRoute, useRouter } from 'vue-router';
import ErrorBanner from '../components/ErrorBanner.vue';
import { useSession } from '../stores/session';

const { t } = useI18n();
const session = useSession();
const router = useRouter();
const route = useRoute();
const email = ref('');
const password = ref('');
const busy = ref(false);
const error = ref<unknown>(null);
async function submit(): Promise<void> {
  busy.value = true;
  error.value = null;
  try {
    await session.login(email.value.trim(), password.value);
    const next = route.query.next;
    // Chemin interne uniquement : pas de redirection ouverte.
    await router.push(typeof next === 'string' && /^\/o\/[0-9a-f-]{36}\//.test(next) ? next : { name: 'home' });
  } catch (e) {
    error.value = e;
    password.value = '';
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <q-layout>
    <q-page-container>
      <q-page class="flex flex-center q-pa-md">
        <q-form class="full-width" style="max-width: 360px" @submit="submit">
          <h1 class="text-h5 text-weight-medium">AppGuardian</h1>
          <ErrorBanner :error="error" />
          <q-input v-model="email" outlined type="email" autocomplete="username" autofocus :label="t('login.email')" :rules="[(v: string) => !!v || t('common.required')]" />
          <q-input v-model="password" outlined type="password" autocomplete="current-password" :label="t('login.password')" :rules="[(v: string) => !!v || t('common.required')]" />
          <q-btn class="full-width q-mt-sm" color="primary" no-caps unelevated type="submit" :loading="busy" :label="t('login.submit')" />
        </q-form>
      </q-page>
    </q-page-container>
  </q-layout>
</template>
