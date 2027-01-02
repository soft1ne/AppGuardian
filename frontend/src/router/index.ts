import { createRouter, createWebHistory, type RouteRecordRaw } from 'vue-router';
import { setUnauthenticatedHandler } from '../services/api';
import { useSession } from '../stores/session';

export const routes: RouteRecordRaw[] = [
  { path: '/login', name: 'login', component: () => import('../pages/Login.vue') },
  { path: '/', name: 'home', component: () => import('../pages/Home.vue') },
  {
    path: '/o/:org', component: () => import('../components/OrganizationLayout.vue'), props: true,
    children: [
      { path: '', redirect: { name: 'overview' } },
      { path: 'overview', name: 'overview', component: () => import('../pages/Overview.vue'), props: true },
      { path: 'applications', name: 'applications', component: () => import('../pages/Applications.vue'), props: true },
      { path: 'applications/:id', name: 'application', component: () => import('../pages/ApplicationPlan.vue'), props: true },
      { path: 'applications/:id/versions', name: 'application-versions', component: () => import('../pages/ApplicationVersions.vue'), props: true },
      { path: 'applications/:id/evidence', name: 'application-evidence', component: () => import('../pages/ApplicationDetail.vue'), props: true },
      { path: 'applications/:id/corrections', name: 'application-corrections', component: () => import('../pages/ApplicationCorrections.vue'), props: true },
      { path: 'corrections', name: 'corrections', component: () => import('../pages/CorrectionRules.vue'), props: true },
      { path: 'corrections/:id', name: 'correction', component: () => import('../pages/CorrectionDetail.vue'), props: true },
      { path: 'actions/:id', name: 'action', component: () => import('../pages/ActionDetail.vue'), props: true },
      { path: 'alerts', name: 'alerts', component: () => import('../pages/Alerts.vue'), props: true },
      { path: 'ci', name: 'ci', component: () => import('../pages/CiAccess.vue'), props: true },
      { path: 'scans/:id', name: 'scan', component: () => import('../pages/ScanDetail.vue'), props: true },
      { path: 'findings', name: 'findings', component: () => import('../pages/Findings.vue'), props: true },
      { path: 'findings/:id', name: 'finding', component: () => import('../pages/FindingDetail.vue'), props: true },
      { path: 'connections', name: 'connections', component: () => import('../pages/Connections.vue'), props: true },
      { path: 'agents', name: 'agents', component: () => import('../pages/Agents.vue'), props: true },
      { path: 'jobs', name: 'jobs', component: () => import('../pages/Jobs.vue'), props: true },
      { path: 'jobs/:id', name: 'job', component: () => import('../pages/JobDetail.vue'), props: true },
    ],
  },
  { path: '/:rest(.*)*', redirect: '/' },
];

export const router = createRouter({ history: createWebHistory(), routes });

router.beforeEach(async (to) => {
  const session = useSession();
  try {
    await session.load();
  } catch {
    // API injoignable : la page de connexion affiche l'erreur à la première tentative.
    return to.name === 'login' ? true : { name: 'login' };
  }
  if (session.identity === null) return to.name === 'login' ? true : { name: 'login', query: to.fullPath === '/' ? {} : { next: to.fullPath } };
  if (to.name === 'login') return { name: 'home' };
  const org = typeof to.params.org === 'string' ? to.params.org : null;
  if (org !== null && !session.identity.organizations.some((o) => o.id === org)) return { name: 'home' };
  session.organizationId = org;
  return true;
});

setUnauthenticatedHandler(() => {
  const session = useSession();
  if (session.identity !== null) {
    session.clear();
    void router.push({ name: 'login' });
  }
});
