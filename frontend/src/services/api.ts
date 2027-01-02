import type { components } from './api-types';

type Schemas = components['schemas'];
export type Organization = Schemas['OrganizationMembership'];
export type Application = Schemas['Application'];
export type Environment = Schemas['Environment'];
export type Zone = Schemas['Zone'];
export type Pool = Schemas['Pool'];
export type Agent = Schemas['Agent'];
export type Job = Schemas['Job'];
export type JobDetail = Schemas['JobDetail'];
export type Overview = Schemas['Overview'];
export type Assessment = Schemas['Assessment'];
export type Connection = Schemas['Connection'];
export type Resource = Schemas['Resource'];
export type Scan = Schemas['Scan'];
export type ScanDetail = Schemas['ScanDetail'];
export type Component = Schemas['Component'];
export type Finding = Schemas['Finding'];
export type Observation = Schemas['Observation'];
export type MaintenancePlan = Schemas['MaintenancePlan'];
export type MaintenanceAction = Schemas['MaintenanceAction'];
export type MaintenanceActionDetail = Schemas['MaintenanceActionDetail'];
export type Evaluation = Schemas['Evaluation'];
export type Deployment = Schemas['Deployment'];
export type DeployedSubject = Schemas['DeployedSubject'];
export type EnvironmentExposure = Schemas['EnvironmentExposure'];
export type EvidenceImport = Schemas['EvidenceImport'];
export type MachineToken = Schemas['MachineToken'];
export type Notification = Schemas['Notification'];
export type NotificationPreference = Schemas['NotificationPreference'];
export type Watch = Schemas['Watch'];
export type Remediation = Schemas['Remediation'];
export type RemediationSummary = Schemas['RemediationSummary'];
export type RemediationPolicy = Schemas['RemediationPolicy'];
export type PublicationSetting = Schemas['PublicationSetting'];
export type PolicyException = Schemas['PolicyException'];
export type RemediationControl = Schemas['RemediationControl'];
export type EnrollmentToken = Schemas['EnrollmentToken'];
export type Identity = { user: { id: string; email: string }; organizations: Organization[] };
export type Page<T> = { data: T[]; meta: { next_cursor: string | null } };

/** Erreur d'API réduite à ce que l'interface peut afficher sans risque. */
export class ApiError extends Error {
  constructor(readonly status: number, readonly code: string, readonly requestId?: string, readonly fields: Record<string, string[]> = {}) {
    super(code);
  }
}

const TIMEOUT_MS = 15_000;
let onUnauthenticated: () => void = () => undefined;
export const setUnauthenticatedHandler = (handler: () => void): void => { onUnauthenticated = handler; };

const xsrf = (): string => decodeURIComponent(document.cookie.match(/(?:^|; )XSRF-TOKEN=([^;]*)/)?.[1] ?? '');

async function request<T>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
  if (method !== 'GET' && xsrf() === '') await request('GET', '/auth/csrf');
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      credentials: 'same-origin',
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { Accept: 'application/json', ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...(method === 'GET' ? {} : { 'X-XSRF-TOKEN': xsrf() }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, 'NETWORK');
  }
  if (response.status === 204) return undefined as T;
  const payload = await response.json().catch(() => null) as Record<string, unknown> | null;
  if (!response.ok) {
    const code = typeof payload?.code === 'string' ? payload.code : 'unknown';
    if (code === 'UNAUTHENTICATED') onUnauthenticated();
    throw new ApiError(response.status, code, payload?.request_id as string | undefined, payload?.errors as Record<string, string[]> | undefined);
  }
  return payload as T;
}

const data = async <T>(promise: Promise<{ data: T }>): Promise<T> => (await promise).data;
const query = (params: Record<string, string | null | undefined>): string => {
  const entries = Object.entries(params).filter((e): e is [string, string] => Boolean(e[1]));
  return entries.length ? `?${new URLSearchParams(entries)}` : '';
};
/** Une clé par intention de création : un nouvel envoi après coupure ne crée pas de doublon. */
const idempotent = (key: string) => ({ 'Idempotency-Key': key });
export const newIdempotencyKey = (): string => crypto.randomUUID();

export const api = {
  login: (email: string, password: string) => data<Identity>(request('POST', '/auth/login', { email, password })),
  logout: () => request<undefined>('POST', '/auth/logout'),
  me: () => data<Identity>(request('GET', '/me')),
  overview: (org: string) => data<Overview>(request('GET', `/orgs/${org}/overview`)),
  applications: (org: string, p: { cursor?: string | null; q?: string } = {}) => request<Page<Application>>('GET', `/orgs/${org}/applications${query(p)}`),
  application: (org: string, id: string) => data<Application>(request('GET', `/orgs/${org}/applications/${id}`)),
  createApplication: (org: string, body: Pick<Application, 'slug' | 'name' | 'criticality' | 'exposure'>, key: string) => data<Application>(request('POST', `/orgs/${org}/applications`, body, idempotent(key))),
  environments: (org: string, id: string) => request<Page<Environment>>('GET', `/orgs/${org}/applications/${id}/environments?limit=100`),
  createEnvironment: (org: string, app: string, body: Pick<Environment, 'slug' | 'kind' | 'zone_id'>, key: string) => data<Environment>(request('POST', `/orgs/${org}/applications/${app}/environments`, body, idempotent(key))),
  zones: (org: string) => request<Page<Zone>>('GET', `/orgs/${org}/zones?limit=100`),
  createZone: (org: string, body: Pick<Zone, 'name' | 'network_mode'>, key: string) => data<Zone>(request('POST', `/orgs/${org}/zones`, body, idempotent(key))),
  pools: (org: string) => request<Page<Pool>>('GET', `/orgs/${org}/pools?limit=100`),
  createPool: (org: string, body: Pick<Pool, 'zone_id' | 'name' | 'allowed_job_types'>, key: string) => data<Pool>(request('POST', `/orgs/${org}/pools`, body, idempotent(key))),
  updatePool: (org: string, id: string, allowed: Pool['allowed_job_types']) => data<Pool>(request('PATCH', `/orgs/${org}/pools/${id}`, { allowed_job_types: allowed })),
  enrollmentToken: (org: string, pool: string) => data<EnrollmentToken>(request('POST', `/orgs/${org}/pools/${pool}/enrollment-tokens`, {})),
  agents: (org: string, cursor?: string | null) => request<Page<Agent>>('GET', `/orgs/${org}/agents${query({ cursor })}`),
  revokeAgent: (org: string, id: string, reason: string) => request<undefined>('POST', `/orgs/${org}/agents/${id}/revoke`, { reason }),
  jobs: (org: string, p: { cursor?: string | null; status?: string | null } = {}) => request<Page<Job>>('GET', `/orgs/${org}/jobs${query(p)}`),
  job: (org: string, id: string) => data<JobDetail>(request('GET', `/orgs/${org}/jobs/${id}`)),
  connections: (org: string) => request<Page<Connection>>('GET', `/orgs/${org}/connections?limit=100`),
  createConnection: (org: string, body: Pick<Connection, 'name' | 'pool_id' | 'type' | 'base_url'>, key: string) => data<Connection>(request('POST', `/orgs/${org}/connections`, body, idempotent(key))),
  verifyConnection: (org: string, id: string, key: string) => data<Connection>(request('POST', `/orgs/${org}/connections/${id}/verify`, {}, idempotent(key))),
  resources: (org: string, app: string) => request<Page<Resource>>('GET', `/orgs/${org}/applications/${app}/resources?limit=100`),
  linkResource: (org: string, app: string, body: { connection_id: string; project_key: string; role: Resource['role']; default_ref?: string }, key: string) => data<Resource>(request('POST', `/orgs/${org}/applications/${app}/resources`, body, idempotent(key))),
  scans: (org: string, app: string, cursor?: string | null) => request<Page<Scan>>('GET', `/orgs/${org}/applications/${app}/scans${query({ cursor, limit: '10' })}`),
  launchScan: (org: string, app: string, resource: string, key: string) => data<Scan>(request('POST', `/orgs/${org}/applications/${app}/scans`, { resource_id: resource }, idempotent(key))),
  scan: (org: string, id: string) => data<ScanDetail>(request('GET', `/orgs/${org}/scans/${id}`)),
  components: (org: string, app: string, p: { cursor?: string | null; type?: string; q?: string } = {}) => request<Page<Component>>('GET', `/orgs/${org}/applications/${app}/components${query(p)}`),
  findings: (org: string, p: Record<string, string | null | undefined> = {}) => request<Page<Finding>>('GET', `/orgs/${org}/findings${query(p)}`),
  finding: (org: string, id: string) => data<Finding>(request('GET', `/orgs/${org}/findings/${id}`)),
  observations: (org: string, id: string, cursor?: string | null) => request<Page<Observation>>('GET', `/orgs/${org}/findings/${id}/observations${query({ cursor })}`),
  plan: (org: string, app: string) => data<MaintenancePlan>(request('GET', `/orgs/${org}/applications/${app}/maintenance`)),
  action: (org: string, id: string) => data<MaintenanceActionDetail>(request('GET', `/orgs/${org}/maintenance-actions/${id}`)),
  deployments: (org: string, app: string, cursor?: string | null) => request<Page<Deployment>>('GET', `/orgs/${org}/applications/${app}/deployments${query({ cursor, limit: '10' })}`),
  declareDeployment: (org: string, app: string, body: { environment_id: string; version?: string; resources: DeployedSubject[] }, key: string) => data<Deployment>(request('POST', `/orgs/${org}/applications/${app}/deployments`, body, idempotent(key))),
  exposures: (org: string, app: string, p: Record<string, string | null | undefined> = {}) => request<Page<EnvironmentExposure>>('GET', `/orgs/${org}/applications/${app}/exposures${query(p)}`),
  imports: (org: string, app: string, cursor?: string | null) => request<Page<EvidenceImport>>('GET', `/orgs/${org}/applications/${app}/imports${query({ cursor, limit: '10' })}`),
  machineTokens: (org: string, cursor?: string | null) => request<Page<MachineToken>>('GET', `/orgs/${org}/machine-tokens${query({ cursor })}`),
  createMachineToken: (org: string, body: Pick<MachineToken, 'name' | 'application_id' | 'pool_id' | 'abilities'> & { expires_in_days: number }, key: string) => data<MachineToken>(request('POST', `/orgs/${org}/machine-tokens`, body, idempotent(key))),
  revokeMachineToken: (org: string, id: string, reason: string) => request<undefined>('POST', `/orgs/${org}/machine-tokens/${id}/revoke`, { reason }),
  notifications: (org: string, p: Record<string, string | null | undefined> = {}) => request<Page<Notification>>('GET', `/orgs/${org}/notifications${query(p)}`),
  acknowledge: (org: string, id: string) => data<Notification>(request('POST', `/orgs/${org}/notifications/${id}/acknowledge`, {})),
  preference: (org: string) => data<NotificationPreference>(request('GET', `/orgs/${org}/notification-preference`)),
  setPreference: (org: string, body: Pick<NotificationPreference, 'email_enabled' | 'minimum_severity'>) => data<NotificationPreference>(request('PUT', `/orgs/${org}/notification-preference`, body)),
  watch: (org: string) => data<Watch>(request('GET', `/orgs/${org}/watch`)),
  prepareRemediation: (org: string, action: string, resource: string, key: string) => data<Remediation>(request('POST', `/orgs/${org}/maintenance-actions/${action}/remediations`, { resource_id: resource }, idempotent(key))),
  remediations: (org: string, app: string, cursor?: string | null) => request<Page<RemediationSummary>>('GET', `/orgs/${org}/applications/${app}/remediations${query({ cursor })}`),
  remediation: (org: string, id: string) => data<Remediation>(request('GET', `/orgs/${org}/remediations/${id}`)),
  reviseRemediation: (org: string, id: string, key: string) => data<Remediation>(request('POST', `/orgs/${org}/remediations/${id}/revisions`, undefined, idempotent(key))),
  // La décision et la publication portent sur le contenu affiché : le serveur refuse s'il a changé entre-temps.
  decideRemediation: (org: string, r: Remediation, decision: 'approved' | 'rejected', comment: string) => data<Remediation>(request('POST', `/orgs/${org}/remediations/${r.id}/approve`, { expected_revision: r.revision, context_digest: r.context_digest, decision, ...(comment ? { comment } : {}) })),
  publishRemediation: (org: string, r: Remediation, key: string) => data<Remediation>(request('POST', `/orgs/${org}/remediations/${r.id}/publish`, { expected_revision: r.revision, context_digest: r.context_digest }, idempotent(key))),
  cancelRemediation: (org: string, id: string, reason: string) => data<Remediation>(request('POST', `/orgs/${org}/remediations/${id}/cancel`, { reason })),
  patchUrl: (org: string, id: string) => `/api/v1/orgs/${org}/remediations/${id}/patch`,
  publication: (org: string, resource: string) => data<PublicationSetting>(request('GET', `/orgs/${org}/resources/${resource}/publication`)),
  setPublication: (org: string, resource: string, body: Pick<PublicationSetting, 'mode' | 'opening_effect'> & { pool_id?: string; accept_unprotected_target: boolean }) => data<PublicationSetting>(request('PUT', `/orgs/${org}/resources/${resource}/publication`, body)),
  remediationPolicy: (org: string) => data<RemediationPolicy>(request('GET', `/orgs/${org}/remediation-policy`)),
  setRemediationPolicy: (org: string, version: number, rules: RemediationPolicy['rules']) => data<RemediationPolicy>(request('PUT', `/orgs/${org}/remediation-policy`, { rules }, { 'If-Match': `"${version}"` })),
  exceptions: (org: string, cursor?: string | null) => request<Page<PolicyException>>('GET', `/orgs/${org}/policy-exceptions${query({ cursor })}`),
  requestException: (org: string, body: Pick<PolicyException, 'rule' | 'ecosystem' | 'package' | 'version' | 'reason'> & { expires_in_days: number }, key: string) => data<PolicyException>(request('POST', `/orgs/${org}/policy-exceptions`, body, idempotent(key))),
  decideException: (org: string, id: string, decision: 'approved' | 'rejected' | 'revoked') => data<PolicyException>(request('POST', `/orgs/${org}/policy-exceptions/${id}/decide`, { decision })),
  remediationControl: (org: string) => data<RemediationControl>(request('GET', `/orgs/${org}/remediation-control`)),
  setRemediationControl: (org: string, action: 'stop' | 'resume', reason: string) => data<RemediationControl>(request('POST', `/orgs/${org}/remediation-control/${action}`, { reason })),
  artifactUrl: (org: string, id: string) => `/api/v1/orgs/${org}/artifacts/${id}/download`,
  cancelJob: (org: string, id: string, reason: string) => data<Job>(request('POST', `/orgs/${org}/jobs/${id}/cancel`, { reason })),
};
