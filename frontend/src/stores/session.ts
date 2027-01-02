import { defineStore } from 'pinia';
import { computed, ref } from 'vue';
import { api, ApiError, type Identity, type Organization } from '../services/api';

type Role = Organization['role'];
/** Confort d'affichage seulement : l'autorisation réelle est toujours faite par l'API. */
const CAN = {
  manageInfrastructure: ['owner', 'admin'],
  readInfrastructure: ['owner', 'admin', 'security', 'maintainer'],
  writeApplications: ['owner', 'admin', 'maintainer'],
  readRawEvidence: ['owner', 'admin', 'security'],
  acknowledgeAlerts: ['owner', 'admin', 'security', 'maintainer'],
  prepareRemediations: ['owner', 'admin', 'security', 'maintainer'],
  governRemediations: ['owner', 'admin', 'security'],
  runScans: ['owner', 'admin', 'security', 'maintainer'],
} satisfies Record<string, Role[]>;

export const useSession = defineStore('session', () => {
  const identity = ref<Identity | null>(null);
  const loaded = ref(false);
  const organizationId = ref<string | null>(null);
  const organization = computed(() => identity.value?.organizations.find((o) => o.id === organizationId.value) ?? null);
  const can = (action: keyof typeof CAN): boolean => {
    const role = organization.value?.role;
    return role !== undefined && (CAN[action] as Role[]).includes(role);
  };

  async function load(): Promise<void> {
    if (loaded.value) return;
    try {
      identity.value = await api.me();
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 401) throw error;
      identity.value = null;
    }
    loaded.value = true;
  }
  async function login(email: string, password: string): Promise<void> {
    identity.value = await api.login(email, password);
    loaded.value = true;
  }
  function clear(): void {
    identity.value = null;
    organizationId.value = null;
    loaded.value = true;
  }
  async function logout(): Promise<void> {
    await api.logout();
    clear();
  }
  return { identity, organizationId, organization, can, load, login, logout, clear };
});
