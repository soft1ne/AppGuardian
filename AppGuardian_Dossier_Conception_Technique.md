# AppGuardian — Dossier de conception technique

**Version :** 1.0 — proposition d'architecture  
**Date :** 1er janvier 2027  
**Statut :** cahier de conception de référence à valider avant implémentation  
**Destinataires :** développeurs, architectes, exploitants, Claude Code et Codex

> AppGuardian est une plateforme de gouvernance et de maintien en condition de sécurité et de support d'un parc applicatif, qu'il soit issu du vibe coding ou du développement traditionnel. Elle ne remplace ni l'hébergeur, ni la CI/CD, ni le WAF existant.

## 0. Guide d'utilisation pour un agent de développement

Ce document constitue le contrat cible. Les exigences numérotées sont normatives pour l'implémentation du MVP. Les exemples sont des interfaces **à construire**, pas des fonctionnalités déjà disponibles.

1. Lire intégralement ce document ; créer un fichier `AGENTS.md` reprenant les invariants de la section 19, un dossier `docs/adr/` et un backlog traçable.
2. Implémenter les phases dans l'ordre, une tranche verticale à la fois. Ne pas anticiper une fonctionnalité hors périmètre.
3. Écrire les contrats OpenAPI et JSON Schema avant les implémentations clientes et serveur ; générer ou vérifier les types.
4. À chaque phase : migrations réversibles quand cela est sûr, tests positifs et négatifs, documentation d'exploitation, commandes reproductibles et démonstration locale.
5. Les simulations servent uniquement aux tests et sont identifiées comme telles. Ne jamais présenter un scan fictif, un résultat incomplet ou des données obsolètes comme une conformité réelle.
6. Si un choix marqué [H] ou [P] ne fonctionne pas, ouvrir un ADR avec les alternatives et preuves ; ne pas affaiblir une frontière de sécurité pour faire passer les tests.
7. Avant tout déploiement réel, exécuter les gates de livraison, notamment isolation, restauration et revue de sécurité.

### 0.1. Statut des décisions

- **[V] Validé par le brief ou les échanges :** objectif et périmètre de principe ; ne signifie pas que le code existe ou a été testé.
- **[D] Décision de conception proposée :** règle de référence pour développer, à amender explicitement par ADR.
- **[H] Hypothèse :** à vérifier sur des clients pilotes.
- **[P] Preuve de faisabilité requise :** à démontrer par un spike/test avant généralisation.

| ID | Statut | Décision |
|---|---|---|
| ADR-001 | V | Laravel, Vue 3/Quasar, PostgreSQL, Redis et agent Go. |
| ADR-002 | V | Même produit SaaS et On-Premise ; fonctionnement isolé, sans IA ; aucune installation obligatoire par application. |
| ADR-003 | D | Monolithe Laravel modulaire ; plan d'exécution séparé. |
| ADR-004 | D | PostgreSQL source de vérité des missions ; Redis uniquement pour Horizon, cache et traitements internes. |
| ADR-005 | D | Agent en mode pull HTTPS ; protocole v1 typé, lease, fencing et idempotence. |
| ADR-006 | D | Multi-tenant par organisation, RLS en défense supplémentaire, artefacts isolés. |
| ADR-007 | D | MVP lecture seule ; aucune exécution du code client ni modification de dépôt. |
| ADR-008 | D | Trivy + Syft + Gitleaks ; règles EOL locales ; pas de moteur externe obligatoire. |
| ADR-009 | D | CycloneDX JSON et Package URL (PURL) comme formats d'interopérabilité ; format natif des scanners conservé selon politique. |
| ADR-010 | D | GitLab Self-Managed, GitHub App et registre OCI ; CI CLI ; association explicite source/build/runtime. |
| ADR-011 | D | Mise à jour offline par bundle signé, activation atomique et suivi de fraîcheur. |
| ADR-012 | P | Compatibilité des versions épinglées des scanners avec les bundles, licences et redistribution. |
| ADR-013 | P | Exécution isolée des scanners sur entrées adversariales ; charge et limites réalistes. |
| ADR-014 | H | Premier marché : équipes exploitant 10 à 200 applications web/containerisées ; capacité et tarif à valider. |
| ADR-015 | D | Pas de gateway, de correctif autonome, ni d'agent IA dans le MVP ; intégrations futures prévues. |

**Aucune validation de performance, de conformité réglementaire ou de viabilité commerciale n'est acquise à ce stade.**

## 1. Objectifs et périmètre

### 1.1. Valeur métier

Pour un responsable d'applications, répondre à quatre questions :

- Quelles applications et versions existent, et lesquelles tournent réellement ?
- Quelles vulnérabilités concernent ces versions, avec quelle preuve et quelle fraîcheur ?
- Quels socles sont en fin de support et quelles corrections sont possibles ?
- Une release répond-elle aux politiques de l'organisation ?

### 1.2. MVP livrable (P0)

| ID | Fonction | Résultat observable |
|---|---|---|
| MVP-01 | Organisations, comptes, RBAC, zones, pools agents | Utilisateur limité à ses organisations et rôles |
| MVP-02 | Enregistrement, heartbeat, jobs, retries, audit | Agent local exécute une mission assignée |
| MVP-03 | Connexion GitLab/GitHub et import manuel | Découverte en lecture seule et rattachement d'un dépôt |
| MVP-04 | Inventaire Git, image OCI et import SBOM | Snapshot immuable identifié par commit ou digest |
| MVP-05 | Scans Trivy, Syft, Gitleaks + détection EOL | Résultats normalisés, preuves, couverture |
| MVP-06 | Déclaration de runtime via CLI/pipeline | Relation environnement → digest constaté ou déclaré |
| MVP-07 | Surveillance récurrente et notifications | Alerte lors d'une nouvelle vulnérabilité ou obsolescence |
| MVP-08 | Politiques et gate CI non destructif | Verdict PASS/FAIL/UNKNOWN et code retour |
| MVP-09 | Mode sans Internet, bundles signés | Scans locaux sans appels externes |
| MVP-10 | Interface Quasar, exports JSON, audit | Parc, détail application, jobs, findings et fraîcheur |
| MVP-11 | Livraison Docker Compose et runbook | Installation reproductible, restauration testée |

Écosystèmes applicatifs prioritaires : npm (lockfiles npm, puis pnpm/yarn si validés), Composer, Docker/OCI Linux amd64 et arm64. La détection d'autres formats peut être opportuniste, mais la couverture est explicitement déclarée. Runtime réel : MVP = rapport d'inventaire CI ou déclaration manuelle non vérifiée ; collecteur Swarm contrôlé en P1.

### 1.3. Hors MVP

- Exécution de scripts npm/composer, build ou test de code client ; ZAP actif, fuzzing, pentest.
- Écriture Git, Renovate piloté, correctifs IA, migration DB, déploiement ou rollback client.
- WAF/gateway managée, accès direct au trafic, modification DNS.
- Monitoring APM, logs métier, collecte de données de production, sauvegarde client.
- Découverte automatique sans limite, administration Docker/Kubernetes, intégration propriétaire ODE/OKAPI.
- SSO OIDC complet (P1, sauf exigence pilote). Kubernetes/Helm, agent Windows natif et haute disponibilité multi-sites (P1+).

Le MVP n'atteste pas l'absence de failles métier ; pas de promesse de sécurité absolue ni de SLA commercial initial.

### 1.4. Profils et scénarios

| Profil | Scénario |
|---|---|
| Propriétaire de petite application | Connecte GitHub via SaaS ; aucun agent installé chez lui. |
| Responsable de parc | Découvre plusieurs dépôts GitLab internes ; suit versions et risques par environnement. |
| DevOps | Publie une SBOM et le digest d'une release ; appelle le gate CI. |
| RSSI | Définit politiques, suit exceptions et fraîcheur, exporte les preuves. |
| Administrateur réseau isolé | Installe serveur + agents ; importe des bundles depuis un sas. |

## 2. Architecture et modes de déploiement

### 2.1. Vue logique

```mermaid
flowchart TB
    U[Utilisateur / navigateur] -->|HTTPS| E[Reverse proxy]
    E --> F[Vue / Quasar]
    E --> API[API Laravel]
    API --> DB[(PostgreSQL)]
    API --> R[(Redis)]
    R --> H[Horizon]
    H --> DB
    API --> O[Stockage privé des artefacts]
    S[Scheduler] --> DB
    A[Agent Go: pool de zone] -->|HTTPS sortant / pull| E
    A --> G[Git autorisé]
    A --> I[Registry OCI autorisé]
    A --> X[Exécuteur de scanners isolé]
    CI[Runner CI existant / CLI] -->|HTTPS| E
    M[Importateur de bundles] --> DB
    M --> O
    A -->|bundle vérifié| E
```

**Control plane** : Laravel, UI, identités, inventaire, jobs, politiques, notifications, stockage, audit. Il n'exécute jamais le code client.

**Execution plane** : agents et CLI Go. Un agent reçoit des missions uniquement de son pool et de son organisation. Il analyse localement. Un environnement SaaS utilise également ce protocole, avec des workers d'entreprise dédiés ou des workers cloisonnés.

**Gateway réseau** : le reverse proxy du produit lui-même ne constitue pas un WAF pour les applications clientes.

### 2.2. Matrice de déploiement

| Mode | Serveur | Agent | Flux requis |
|---|---|---|---|
| SaaS public | Hébergé par AppGuardian | Géré par AppGuardian | Client → API ; exécuteur → Git/OCI autorisés |
| Hybride | SaaS | Chez le client | Agent → SaaS:443 via proxy autorisé ; agent → Git/OCI privés |
| On-Premise | Chez le client | Chez le client, mutualisé par zone | Agent → serveur interne:443 ; aucun Internet obligatoire |
| Air-gap | On-Premise | On-Premise | Identique + import manuel des images, règles et bases signées |
| CI uniquement | Tous | Aucun daemon obligatoire | Runner → API ; scans/import SBOM autorisés |

Un agent par zone de confiance (DEV/INT/PROD ou réseau), et non par application. Plusieurs agents par pool pour la capacité. Aucun pool ne traverse automatiquement des zones. Pour du SaaS multi-tenant, ne pas recycler un workspace ou des secrets entre tenants ; au MVP, des agents dédiés à une organisation, provisionnés côté opérateur.

En mode hybride, envoyer vers le serveur uniquement métadonnées et findings expurgés ; le code, les images et les preuves brutes restent localement sauf activation explicite. Une entreprise qui refuse toute sortie de données utilise On-Premise. L'agent privé n'est pas un tunnel d'accès réseau général.

### 2.3. Réseau

| Origine → destination | Protocole | Règle |
|---|---|---|
| Navigateur → frontal | HTTPS 443 | Authentification et rate limiting |
| Agent/CLI → frontal | HTTPS 443 | Identité machine, scopes ; pas de connexion entrante agent |
| Laravel → PostgreSQL/Redis/stockage | Réseau privé | Pas de ports publics |
| Agent fetcher → Git/OCI | HTTPS | Liste locale autorisée, TLS, authentification limitée |
| Scanner → réseau | Aucun | Contenu et bases montés en lecture seule |
| Mirror connecté → upstream | HTTPS | Sources explicitement autorisées |
| Serveur/worker → notifications | SMTP interne ou webhook approuvé | Optionnel ; aucun SaaS obligatoire |

Proxy d'entreprise, NO_PROXY, CA interne, mTLS (profil prod) et rotation des certificats ; interdiction des options TLS insecure. Les proxies et DNS sont configurés localement, jamais par un dépôt scanné.

### 2.4. Stack et versions

| Élément | Proposition |
|---|---|
| Laravel/PHP | Baseline Laravel 12 + PHP 8.4 si encore supportés au démarrage ; sinon branche stable supportée validée par ADR |
| UI | Vue 3, Quasar 2, TypeScript, Pinia, Vite |
| Data | PostgreSQL 17/18 supporté, Redis compatible Horizon |
| Agent/CLI | Go stable supporté, HTTP JSON, exécution locale par argv |
| Stockage | Interface S3-compatible ou filesystem privé pour teste/dev |
| Auth | Sessions Laravel/Sanctum (SPA même origine), tokens machine distincts |
| Outils | Syft, Trivy, Gitleaks, Git, OCI client |
| Distribution | Images OCI Linux amd64/arm64 épinglées par digest |

Ne pas interpréter ces versions comme vérifiées compatibles. Phase 0 : matrice des versions et licences, lockfiles, fichier `versions.lock` avec versions et digests ; aucun tag latest en livraison. Vérifier également les droits de redistribution des bases, règles et images ; Redis et stockage peuvent nécessiter un choix de distribution compatible avec l'offre commerciale.

## 3. Organisation du code et conventions

```text
appguardian/
  AGENTS.md
  README.md
  Makefile
  versions.lock
  docs/
    adr/
    runbooks/
    architecture/
  contracts/
    openapi.yaml
    schemas/job-envelope.v1.json
    schemas/jobs/
    schemas/results/
    schemas/bundle-manifest.v1.json
    fixtures/
  backend/
    app/Domain/{Identity,Tenancy,Applications,Integrations,Inventory,Jobs,Findings,Policies,Updates,Audit}
    app/Http/{Controllers,Middleware,Requests,Resources}
    app/Infrastructure/{Persistence,Storage,Crypto,Notifications}
    app/Console/Commands/
    app/Jobs/
    database/{migrations,factories,seeders}
    tests/{Unit,Feature,Integration}
  frontend/
    src/{pages,components,stores,services,router}
    tests/
  agent/
    cmd/{guardian-agent,guardian-cli,guardian-mirror}/
    internal/{api,identity,config,lease,executor,workspace,connectors,scanners,normalize,mirror}
    go.mod
  deploy/
    compose.yaml
    compose.dev.yaml
    compose.agent.yaml
    compose.airgap.yaml
    images/
    scripts/
  tests/{contract,e2e,security,airgap,load}/
  .gitlab-ci.yml
  .github/workflows/
```

Laravel : controllers minces, FormRequests, Policies, services d'application transactionnels, repositories quand utiles. Événements versionnés via outbox pour effets asynchrones. Pas de microservice par scanner. PHP strict types, Pint, PHPStan/Larastan ; TypeScript strict, ESLint, Vue typecheck ; Go fmt/vet/race.

API et DB : snake_case ; UUID v7 côté serveur (ou UUID v4 si bibliothèque retenue) ; dates UTC ISO 8601 ; tailles en octets, durées en secondes. Pas d'entiers séquentiels publics. JSON Schema strict pour missions, résultats et bundles. Toute évolution incompatible implique une nouvelle version de contrat.

## 4. Données et identité

### 4.1. Principes

Application = entité métier indépendante d'un dépôt, d'un environnement, d'une image. Resource = objet technique. Snapshot = observation immuable à un instant donné. Déploiement = provenance entre release, environnement et artefact. Finding = état d'un risque identifié, avec historique d'observations. Les scans sont des preuves, pas des vérités absolues.

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ MEMBERSHIPS : contains
    ORGANIZATIONS ||--o{ APPLICATIONS : owns
    ORGANIZATIONS ||--o{ ZONES : defines
    ZONES ||--o{ AGENT_POOLS : contains
    AGENT_POOLS ||--o{ AGENTS : registers
    APPLICATIONS ||--o{ ENVIRONMENTS : has
    APPLICATIONS ||--o{ APPLICATION_RESOURCES : maps
    RESOURCES ||--o{ APPLICATION_RESOURCES : linked
    RESOURCES ||--o{ SNAPSHOTS : observed
    APPLICATIONS ||--o{ DEPLOYMENTS : releases
    SNAPSHOTS ||--o{ SNAPSHOT_COMPONENTS : contains
    COMPONENTS ||--o{ SNAPSHOT_COMPONENTS : references
    JOBS ||--o{ JOB_ATTEMPTS : leases
    JOB_ATTEMPTS ||--o{ ARTIFACTS : produces
    FINDINGS ||--o{ FINDING_OBSERVATIONS : tracks
    APPLICATIONS ||--o{ FINDINGS : affected
    POLICIES ||--o{ POLICY_VERSIONS : revises
    POLICY_VERSIONS ||--o{ POLICY_EVALUATIONS : evaluates
```

### 4.2. Modèle relationnel normatif

Notation : PK UUID sauf mention ; FK = clé étrangère ; UQ = unicité ; NN = non nul ; jsonb validé ; tous les objets tenant portent `organization_id` NN, `created_at`, et `updated_at` quand mutables. Les FK entre tables tenant sont composites `(organization_id, id)` vers un couple UNIQUE équivalent. Les relations critiques (application/environnement/zone) sont également contraintes ou vérifiées sous transaction.

| Table | Colonnes principales et contraintes / index |
|---|---|
| organizations | id, slug UQ, name, status(active/suspended), data_policy jsonb, timezone |
| users | id, email normalisé UQ, password_hash, status, last_login_at ; MFA P1 |
| memberships | organization_id, user_id, role ; PK(org,user) |
| zones | id, name, trust_level, network_mode(connected/restricted/airgap), UQ(org,name) |
| agent_pools | id, zone_id FK, name, enabled, allowed_job_types jsonb, max_concurrency ; UQ(org,zone,name) |
| agents | id, pool_id FK, name, status, version, protocol_version, capabilities jsonb, effective_capacity, last_seen_at, revoked_at, public_key nullable |
| agent_credentials | id, agent_id FK, token_hash UQ, expires_at, revoked_at, last_used_at ; pas de secret clair |
| enrollment_tokens | id, pool_id FK, token_hash UQ, expires_at, used_at, created_by ; usage unique |
| machine_tokens | id, name, token_hash UQ, scopes jsonb, expires_at, revoked_at, application_id nullable, environment_id nullable |
| applications | id, slug, name, criticality(low/medium/high/critical), owner_membership nullable, exposure(public/internal/unknown), archived_at ; UQ(org,slug) |
| environments | id, application_id FK, zone_id FK, slug, kind(dev/int/staging/preprod/prod/other) ; UQ(org,application,slug) |
| connections | id, zone_id, pool_id, type(gitlab/github/oci), base_url, config jsonb sans secrets, credential_ref, mode(local/server_broker), status, last_verified_at |
| resources | id, connection_id nullable, type(repository/oci_image/http_service/database/runtime), external_key, display_name, locator jsonb sans secret, status ; UQ(org,connection_id,type,external_key) avec index séparé pour connexions nulles |
| application_resources | id, application_id, resource_id, role(frontend/backend/worker/db/other), environment_id nullable ; unicité logique incluant nullable (NULLS NOT DISTINCT ou indexes partiels) |
| discovery_runs | id, connection_id, job_id, status, cursor_metadata, observed_at |
| discovery_items | id, discovery_run_id, provider_id, locator, proposed_resource_id nullable, state(new/linked/ignored) ; UQ(run,provider_id) |
| deployments | id, application_id, environment_id, external_deployment_id, release_label, commit_sha nullable, observed_at, evidence_type(declared/ci_attested/observed), confidence, state(candidate/deployed/superseded/failed) ; UQ(org,environment,external_deployment_id) |
| deployment_resources | id, deployment_id, resource_id, snapshot_id nullable, image_digest nullable, platform nullable ; UQ(org,deployment,resource,platform) nulls not distinct |
| snapshots | id, resource_id, scope(source/build/runtime/import), immutable_ref, platform nullable, content_hash, captured_at, job_attempt_id nullable, coverage jsonb ; UQ(org,resource,scope,immutable_ref,platform,content_hash) |
| components | id, ecosystem, name, version, purl nullable, identity_hash, qualifiers jsonb ; UQ(org,identity_hash) |
| snapshot_components | id, snapshot_id, component_id, locations jsonb, relationship, evidence ; UQ(org,snapshot_id,component_id) |
| sboms | id, snapshot_id, artifact_id, format, spec_version, generator_version, sha256, coverage ; UQ(org,snapshot_id,sha256) |
| jobs | id, pool_id, application_id nullable, resource_id nullable, type, schema_version, parameters jsonb, status, priority, available_at, timeout_seconds, max_attempts, attempts_count, current_attempt_id nullable, lease_generation bigint, idempotency_key nullable, payload_hash, cancellation_requested_at, created_by nullable, completed_at |
| job_attempts | id, job_id, agent_id, generation, lease_token_hash, status, claimed_at, started_at nullable, lease_expires_at, hard_deadline_at, last_heartbeat_at, finished_at, result_hash nullable, error_code nullable, error_detail expurgé ; UQ(org,job_id,generation) |
| artifacts | id, job_attempt_id nullable, kind, object_key UQ, size_bytes, sha256, media_type, state(staged/ready/rejected/expired), expires_at, classification |
| scan_runs | id, snapshot_id nullable, job_attempt_id, scanner, scanner_version, ruleset_version, bundle_id nullable, started_at, completed_at, status, coverage, error_code nullable ; UQ(org,job_attempt_id,scanner) |
| vulnerabilities | catalogue global en lecture seule par tenant : id, namespace, advisory_id, aliases, severity, cvss nullable, kev boolean nullable, updated_at ; UQ(namespace,advisory_id) |
| findings | id, application_id, resource_id, class(cve/secret/eol/config), fingerprint, vulnerability_id nullable, component_id nullable, source_scope, severity, status(open/resolved/suppressed), first_seen_at, last_seen_at, resolved_at nullable, latest_observation_id nullable ; UQ(org,application,resource,fingerprint) |
| finding_observations | id, finding_id, scan_run_id, snapshot_id nullable, evidence jsonb expurgé, fix_version nullable, observed_at, confidence, state(present/absent/unknown) ; UQ(org,finding_id,scan_run_id) |
| runtime_catalog | global : product, cycle, release_date nullable, eol_at nullable, source_url, bundle_version ; PK(product,cycle,bundle_version) |
| exceptions | id, finding_id, rationale, created_by, approved_by, starts_at, expires_at, state ; création et approbation par identités distinctes pour prod |
| policies | id, name, active_version_id nullable, enabled, scope jsonb, priority ; UQ(org,name) |
| policy_versions | id, policy_id, version, rules jsonb, created_by, immutable ; UQ(org,policy_id,version) |
| policy_evaluations | id, policy_version_id, application_id, environment_id, deployment_id nullable, snapshot_refs jsonb, bundle_id nullable, verdict(pass/fail/unknown), evidence jsonb, evaluated_at |
| bundles | global par installation : id, sequence UQ, manifest_sha256 UQ, version, issued_at, expires_at, state, origin, signature_key_id, compatibility jsonb |
| audit_logs | id, actor_type, actor_id nullable, action, resource_type, resource_id nullable, outcome, request_id, metadata expurgé, occurred_at ; append-only |
| outbox_events | id, event_type, payload jsonb, available_at, published_at nullable, attempt_count |
| notification_events | id, finding_id nullable, dedupe_key, channel, status, attempt_count, sent_at nullable ; UQ(org,dedupe_key,channel) |
| idempotency_records | org, actor_scope, endpoint, key, request_hash, response_status, response_ref, expires_at ; PK(org,actor_scope,endpoint,key) |

Catalogue global sans données clients : seuls les services d'import dédiés peuvent écrire ; le serveur API ne peut que lire. Aucune table globale ne contient de secrets ou de liens entre tenants.

Indexes requis : jobs (org,pool,status,available_at,priority,created_at), tentatives (org,status,lease_expires_at), findings (org,application,status,severity,last_seen_at), snapshots (org,resource,captured_at DESC), deployments (org,environment,observed_at DESC), audit (org,occurred_at DESC), agents (org,pool,last_seen_at). UQ idempotence jobs par org et clé non nulle. Check constraints sur tailles, délais, enums et bornes ; migrations PostgreSQL transactionnelles ; FK cycliques ajoutées après création des tables.

### 4.3. Historisation et cohérence

- Pas de mise à jour des snapshots/SBOM, versions de politiques et observations antérieures.
- Une image est identifiée par digest et plateforme ; un tag seul n'est pas une preuve d'immuabilité.
- Un nouveau scan de code ne résout pas un finding du runtime. La conformité d'un environnement exige une preuve liée à son déploiement courant.
- Une observation tardive ne remplace pas l'état plus récent ; les entrées sont comparées selon scope et ordre d'observation/preuve, et non seule date de réception.
- Pas de rapprochement probabiliste silencieux. L'administrateur confirme les rattachements ambigus.
- Les suppressions d'applications archivent d'abord ; purge asynchrone explicite avec rétention et suppression des objets.

### 4.4. RBAC

| Action | Owner | Admin | Security | Maintainer | Viewer | Agent / CI |
|---|---|---|---|---|---|---|
| Gérer organisation/membres | oui | non pour owner | non | non | non | non |
| Gérer zones/pools/connexions | oui | oui | lecture | lecture | non | non |
| Déclarer applications | oui | oui | lecture | oui | lecture | non |
| Lancer scan lecture seule | oui | oui | oui | oui | non | scope dédié |
| Lire findings normalisés | oui | oui | oui | oui | oui | scope dédié |
| Lire preuves brutes sensibles | politique | politique | politique | non défaut | non | non par défaut |
| Publier politique | oui | oui | oui | non | non | non |
| Demander exception | oui | oui | oui | oui | non | non |
| Approuver exception | oui | oui | oui | non | non | non |
| Exécuter mission | non | non | non | non | non | agent assigné |
| Publier déploiement/SBOM | oui | oui | oui | oui | non | CI app/env scoped |
| Exporter audit | oui | oui | oui | non | non | non |

Une identité humaine peut appartenir à plusieurs organisations. Les identités machine sont spécifiques à une seule organisation et limitées à un pool ou à une application/environnement. Aucun acteur n'obtient les droits d'une autre organisation via le body de requête.

## 5. Contrats API v1

### 5.1. Règles communes

Base `/api/v1`. Requêtes et réponses JSON UTF-8 ; uploads d'artefacts binaires dédiés. API OpenAPI 3.1 dans `contracts/openapi.yaml` ; générer les types TS et Go à partir du contrat. Tout exemple ci-dessous définit des champs stables ; les UUID abrégés dans les exemples ne sont que des valeurs illustratives.

- API navigateur : session same-origin, cookies Secure/HttpOnly/SameSite, CSRF, route organisation `/orgs/{org_id}`.
- API CI : Bearer opaque à scopes et identité d'organisation dérivée du token.
- API agent : Bearer dédié (mTLS supplémentaire en production), identité et pool dérivés du token, indépendants du body.
- Webhooks fournisseurs : vérification cryptographique avant parsing métier et déduplication d'identifiants de livraison. Vérification du type, intégration et dépôt autorisé.
- Pagination cursor opaque : `limit` défaut 25, max 100, tri stable avec UUID en tie-breaker. Réponse `{"data":[],"meta":{"next_cursor":null}}`.
- Filtrages de statut, gravité, environnement, application et période documentés ; validation stricte.
- Idempotency-Key UUID pour mutations rejouables : même clé et même hash → résultat initial, autre body → 409, portée acteur/org/route ; TTL 24 h minimum, plus long pour imports. Les replays sensibles doivent toujours vérifier l'autorisation actuelle. Ne jamais journaliser des secrets ni renvoyer en clair un ancien token après enrollment.
- Correlation ID retourné par `X-Request-ID`. Erreurs au format RFC 9457, type URI interne, code applicatif stable ; jamais de stack trace en prod.

```json
{
  "type": "urn:appguardian:problem:lease-lost",
  "title": "Bail de mission perdu",
  "status": 409,
  "code": "LEASE_LOST",
  "detail": "Cette tentative ne possède plus le bail actif.",
  "request_id": "01800000-0000-7000-8000-000000000001"
}
```

Codes : 400 invalid JSON, 401 auth absente/invalide, 403 interdit dans son tenant, 404 ressource inexistante ou inaccessible d'un autre tenant, 409 conflit/lease/génération, 413 volumétrie, 415 média, 422 validation, 429 quota (`Retry-After`), 503 indisponibilité transitoire. Aucune erreur ne doit exposer l'existence d'objets d'un autre tenant.

### 5.2. API administration et UI

Les écritures sont auditées et vérifient la version de ressource via `If-Match` sur les mises à jour concurrentes (412 en cas de conflit).

| Méthode et route (préfixe /orgs/{org}) | Request utile | Résultat nominal |
|---|---|---|
| GET /overview | filtre zone, période | 200 compteurs et couverture |
| GET/POST /applications | filtres / slug, name, criticality, exposure | 200 / 201 |
| GET/PATCH /applications/{app} | version, champs modifiables | 200 |
| POST /applications/{app}/archive | reason | 200 |
| GET/POST /applications/{app}/environments | name/slug, kind, zone_id | 200 / 201 |
| GET/POST /applications/{app}/resources | resource_id, role, env_id | 200 / 201 |
| GET/POST /connections | type, pool_id, base_url, credential_ref, config | 200 / 201 |
| POST /connections/{id}/verify | {} | 202 job_id |
| POST /connections/{id}/discover | scope validé | 202 job_id |
| GET /discovery-runs/{id}/items | cursor | 200 |
| POST /discovery-items/{id}/link | application_id, role, environment_id | 201 |
| GET /zones ; POST /zones | name, network_mode | 200 / 201 |
| GET /pools ; POST /pools | zone_id, name, allowed_job_types | 200 / 201 |
| POST /pools/{id}/enrollment-tokens | expires_in ≤ 600, name_hint | 201 token affiché 1 fois |
| GET /agents | pool, status | 200 |
| POST /agents/{id}/revoke | reason | 204 |
| POST /applications/{app}/scans | resource_id, ref, pool_id, profile | 202 job_id |
| GET /jobs ; GET /jobs/{id} | filtres | 200 |
| POST /jobs/{id}/cancel | reason | 202 ou 200 terminal |
| GET /applications/{app}/snapshots | scope, resource_id | 200 |
| GET /applications/{app}/components | snapshot_id | 200 |
| GET /findings ; GET /findings/{id} | filtres | 200 |
| GET /findings/{id}/observations | curseur | 200 |
| POST /findings/{id}/exceptions | rationale, expires_at | 201 pending |
| POST /exceptions/{id}/approve | justification | 200 |
| GET/POST /policies | name, scope, rules | 200 / 201 |
| POST /policies/{id}/versions | rules, expected_active_version | 201 |
| POST /policy-evaluations | application_id, env_id, deployment_id | 201 verdict |
| GET /knowledge/status | aucun | 200 fraîcheur et couverture |
| GET /audit-events | période, action | 200 |
| GET /artifacts/{id}/download | aucun | 200 flux autorisé ou URL présignée privée courte |

L'amorçage du premier compte administrateur On-Premise est une commande interactive à usage initial, jamais un utilisateur/password par défaut. Routes globales `GET /me`, `GET /organizations` ; création organisation SaaS selon politique commerciale, On-Premise selon administrateur local.

Exemple de demande de scan :

```json
{
  "resource_id": "01800000-0000-7000-8000-000000000002",
  "ref": "refs/heads/main",
  "pool_id": "01800000-0000-7000-8000-000000000003",
  "profile": "source-standard-v1"
}
```

Le serveur valide l'association app/resource/pool/zone, résout autant que possible le commit exact via connecteur (à défaut l'agent le résout et le déclare avant analyse), puis crée une mission. Un digest OCI est obligatoire pour un scan image après résolution. Un nouveau scan n'écrase pas une mission existante.

Réponse 202 :
```json
{"data":{"job_id":"01800000-0000-7000-8000-000000000004","status":"pending"}}
```

### 5.3. API CI

| Route | Request / effet |
|---|---|
| POST /ci/sboms | Métadonnées application/resource, scope, commit ou digest, format/version et SBOM ; max configurable 20 Mio ; crée un job ingestion |
| POST /ci/deployments | application_id, environment_id, external_deployment_id, state(candidate/deployed/failed), observed_at, commit_sha, release_label, artifacts par resource_id+digest+platform ; idempotent |
| POST /ci/policy/evaluate | application_id, environment_id, deployment_id, policy optional ; verdict lié aux preuves |
| GET /ci/jobs/{id} | statut ingestions autorisées au token |

Exemple de rapport de déploiement :

```json
{
  "application_id":"01800000-0000-7000-8000-000000000010",
  "environment_id":"01800000-0000-7000-8000-000000000011",
  "external_deployment_id":"gitlab:42:deploy:351",
  "release_label":"G1R2C3",
  "state":"deployed",
  "observed_at":"2027-01-01T10:00:00Z",
  "commit_sha":"0123456789abcdef0123456789abcdef01234567",
  "artifacts":[
    {
      "resource_id":"01800000-0000-7000-8000-000000000012",
      "image_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "platform":"linux/amd64"
    }
  ]
}
```

Il s'agit de preuve **déclarée par CI**, pas de constat indépendant en production. La confiance `ci_attested` suppose une identité CI approuvée ; signature d'attestation OCI/in-toto P1. Rejeter date future aberrante, identifiants incompatibles et digests non valides. Une release candidate utilise state=candidate et un external_deployment_id propre ; un rapport post-déploiement distinct utilise state=deployed, référence le candidat ou ses mêmes digests, et rend le précédent déploiement superseded sous transaction. Un candidat ne devient jamais runtime courant par simple verdict PASS. La réponse POST contient data.deployment_id et state pour alimenter GUARDIAN_CANDIDATE_ID.

### 5.4. API agents

Les agents n'ont aucune permission sur l'API humaine. REST et polling long 25 s maximum avec jitter, timeout HTTP > 30 s. Première version : sessions HTTPS, pas de WebSocket.

| Route | Request | Réponse |
|---|---|---|
| POST /agents/enroll | enrollment_token, name, protocol_version, version, capabilities | 201 agent_id, token, expires_at, pool_id |
| POST /agents/rotate-token | Bearer actuel | 201 token remplaçant ; ancien révoqué après courte fenêtre |
| POST /agents/heartbeat | version, capabilities, capacity, active_attempts, bundle_version | 200 server_time, desired_state, current_bundle |
| POST /agents/jobs/claim | capacity=1, job_types, capabilities, supported_schema_versions | 200 envelope ou 204 |
| POST /agents/jobs/{job}/attempts/{attempt}/heartbeat | generation, lease_token, phase, progress | 200 lease_expires_at, cancel_requested |
| POST /agents/jobs/{job}/attempts/{attempt}/start | generation, lease_token | 200 |
| PUT /agents/jobs/{job}/attempts/{attempt}/artifacts/{artifact_key} | headers SHA256, taille, lease/generation, flux | 201 artifact_id ou 200 identique |
| POST /agents/jobs/{job}/attempts/{attempt}/complete | generation, lease_token, result, artifact_ids | 200 état terminal et receipt |
| POST /agents/jobs/{job}/attempts/{attempt}/fail | generation, lease_token, error_code, retryable, safe_detail | 200 état |
| GET /agents/knowledge/manifest | aucun | 200 manifest signé |
| GET /agents/knowledge/bundles/{id} | Range optionnel | 200/206 flux signé et authentifié |

Le token machine est fourni seulement à l'enrollment/rotation. Générer 32 octets aléatoires minimum, stocker seulement un HMAC/hash côté serveur, côté agent stocker dans fichier 0600 ou secret store. Expiration par défaut 30 jours avec rotation proactive ; enrollment 10 minutes et consommation atomique unique. Réenrollment nécessaire si expiré/révoqué. Ne pas placer tokens dans query string, stdout, arguments système ou URL Git.

### 5.5. Envelope de mission

```json
{
  "protocol_version": 1,
  "schema_version": 1,
  "job_id":"01800000-0000-7000-8000-000000000004",
  "attempt_id":"01800000-0000-7000-8000-000000000005",
  "generation": 1,
  "type":"repository.scan",
  "lease_token":"<opaque-one-attempt-secret>",
  "lease_expires_at":"2027-01-01T10:01:30Z",
  "hard_deadline_at":"2027-01-01T10:15:00Z",
  "server_time":"2027-01-01T10:00:00Z",
  "required_capabilities":["git.fetch.v1","trivy.fs.v1","syft.dir.v1","gitleaks.dir.v1"],
  "parameters":{
    "resource_id":"01800000-0000-7000-8000-000000000002",
    "connection_id":"01800000-0000-7000-8000-000000000006",
    "locator":{"project_key":"42","commit":"0123456789abcdef0123456789abcdef01234567"},
    "profile":"source-standard-v1",
    "knowledge_bundle_id":"bundle-20270101-001"
  },
  "limits":{"max_input_bytes":536870912,"max_artifact_bytes":20971520,"cpu_seconds":600}
}
```

Types P0 et paramètres autorisés (champs additionnels rejetés ; JSON Schema discriminé par type) :

| Type | Paramètres | Résultat attendu |
|---|---|---|
| connection.verify | connection_id | reachable, provider_version, permissions observables |
| repository.discover | connection_id, scope_id, cursor optionnel | liste candidate + next_cursor |
| repository.scan | resource_id, connection_id, locator commit/ref, profile, bundle_id | snapshot source + SBOM + observations + couverture |
| image.scan | resource_id, connection_id, repository OCI, digest, platform, bundle_id | snapshot build + SBOM + vulnérabilités |
| sbom.rescan | resource_id, snapshot_id, sbom_artifact_id, bundle_id | observations mises à jour sans refetch |
| eol.evaluate | snapshot_id, bundle_id | observations EOL (serveur ou agent selon lieu données) |

Pas de `command`, script, image d'exécution arbitraire, URL de callback, chemin absolu, texte à interpoler dans un shell ou secret dans un payload. Le serveur fixe limites ; l'agent applique le minimum de ses limites locales et des limites demandées. Chaque type retourne un schéma versionné ; version inconnue = refus explicite, pas d'exécution approximative.

### 5.6. Résultat normalisé

```json
{
  "schema_version": 1,
  "snapshot":{
    "scope":"source",
    "immutable_ref":"0123456789abcdef0123456789abcdef01234567",
    "captured_at":"2027-01-01T10:00:15Z"
  },
  "scanners":[
    {
      "name":"trivy",
      "version":"<version-pinned>",
      "status":"complete",
      "bundle_id":"bundle-20270101-001",
      "coverage":{"ecosystems":["npm","composer"],"unsupported":[]},
      "artifact_ids":["01800000-0000-7000-8000-000000000007"]
    }
  ],
  "findings":[
    {
      "class":"cve",
      "rule_id":"ADVISORY-EXAMPLE-001",
      "aliases":[],
      "component":{"purl":"pkg:npm/example@1.2.3","name":"example","version":"1.2.3"},
      "location":"package-lock.json",
      "severity":"high",
      "fixed_versions":["1.2.4"],
      "confidence":"scanner_reported",
      "evidence":{"source":"trivy","scope":"source"}
    }
  ],
  "overall_status":"partial",
  "warnings":["syft_not_completed","gitleaks_not_completed"]
}
```

Exemple fictif, volontairement partiel (un seul scanner rapporté). Le serveur recalcule la couverture attendue d'après le profil, vérifie les artefacts et refuse toute prétention de complétude incohérente. Un job terminé peut produire un scan partiel : `job.status=succeeded` signifie transport/exécution terminés, pas conformité.

## 6. Protocole leases, concurrence et reprise

### 6.1. Machine d'états

```mermaid
stateDiagram-v2
    [*] --> pending
    pending --> leased: claim atomique
    leased --> running: start
    leased --> retry_wait: bail expire
    running --> succeeded: complete valide
    running --> retry_wait: panne transitoire ou expiration
    running --> failed: erreur permanente ou épuisement
    leased --> failed: erreur permanente ou épuisement
    retry_wait --> pending: délai écoulé
    pending --> cancelled
    retry_wait --> cancelled
    leased --> cancelled: annulation effective
    running --> cancelled: annulation effective
    succeeded --> [*]
    failed --> [*]
    cancelled --> [*]
```

États job : pending, leased, running, retry_wait, succeeded, failed, cancelled. États tentative : leased, running, succeeded, failed, expired, cancelled. Un état terminal de tentative est immuable. Rejouer une mission terminée manuellement crée un nouveau job lié, jamais de retour arrière.

### 6.2. Valeurs initiales configurables

| Paramètre | Défaut |
|---|---:|
| Long polling | 25 s |
| Heartbeat agent | 30 s |
| Agent offline | 90 s sans heartbeat |
| Lease initial / renouvellement | 90 s |
| Heartbeat tentative | 20 s |
| Timeout job source | 900 s |
| Timeout image | 1800 s |
| Tentatives max | 3 (initiale comprise) |
| Retry | 30 s puis 120 s + jitter |
| Concurrence agent | 2 |
| Sweep des leases | toutes les 10 s |

Le temps serveur PostgreSQL est la référence pour acceptation. L'agent calcule une échéance monotone locale à partir de la durée retournée avec marge de sécurité (10 s) ; s'arrête faute de renouvellement. Ne jamais se fier uniquement à l'horloge de l'agent. Le timeout dur ne peut pas être prolongé par heartbeat.

### 6.3. Claim atomique PostgreSQL

Transaction courte ; contexte tenant agent/pool appliqué avant requête ; valider agent actif et quota sous verrou de pool/agent. Ne pas maintenir de transaction pendant long polling. Pseudocode SQL (à implémenter par requêtes paramétrées) :

```sql
BEGIN;
-- lock agent/pool row, verify active identity and available slots.
SELECT id
FROM jobs
WHERE organization_id = :org
  AND pool_id = :pool
  AND status = 'pending'
  AND available_at <= clock_timestamp()
  AND attempts_count < max_attempts
  AND type = ANY(:allowed_types)
  -- AND required capabilities and schema match the validated agent profile
ORDER BY priority DESC, available_at ASC, created_at ASC, id ASC
FOR UPDATE SKIP LOCKED
LIMIT 1;
-- Under the same transaction:
-- create attempt with generation = previous generation + 1,
-- token hash, hard deadline, lease expiry
-- update jobs: current_attempt_id, generation, attempts_count + 1, status leased
COMMIT;
```

Le job et la tentative sont liés par FK composite et verrouillés dans un ordre constant (pool/agent si nécessaire → job → attempt) pour limiter les deadlocks. Le claim vérifie aussi la zone, la disponibilité du bundle et les types autorisés. Limiter la capacité côté serveur, pas seulement la déclaration agent.

Si la réponse claim est perdue, l'agent ne devine jamais le token du bail : attendre expiration et nouvelle tentative (option future de replay chiffré). Si aucune mission compatible, libérer transaction puis attendre par polling avec jitter.

### 6.4. Fencing et validation des retours

Toute mutation provenant d'un job doit vérifier dans la même transaction :

1. identité agent active + tenant/pool corrects ;
2. `current_attempt_id == requested_attempt_id` ;
3. génération identique, jeton du bail valide (comparaison constante) ;
4. état leased/running et `lease_expires_at > clock_timestamp()` et hard deadline non dépassée ;
5. cancellation non effective (en cas d'annulation, seul accusé de cancellation accepté).

Un retour tardif après réattribution est rejeté 409 LEASE_LOST, même s'il est techniquement correct. L'upload d'un artefact doit revérifier ces conditions avant de le rendre ready ; toute donnée d'une tentative perdue reste staging/purgeable. L'ancien agent ne peut pas publier un résultat dans un nouveau bail.

`complete` : vérifier schéma, taille, SHA et propriété de tous les artefacts ; transaction job+attempt+scan_runs+outbox ; enregistrer hash du résultat et receipt. Les findings sont publiés ensuite par worker idempotent. Une répétition exacte de complete d'une tentative déjà réussie renvoie le receipt si l'agent et le jeton correspondent, même après expiration ; une répétition différente renvoie 409. Pas d'effet de bord double. Gate : attendre ingestion normalisée, pas seulement succeeded.

`heartbeat` étend le bail au minimum entre maintenant+90 s et hard deadline ; renvoie aussi cancel_requested. Le sweeper verrouille les jobs actifs expirés, termine la tentative, planifie retry_wait ou failed. Retry_wait → pending à échéance via scheduler. Pour une annulation, marquer demande ; agent arrête subprocess, confirme cancel ; à expiration, sweeper clôture cancelled au lieu de réattribuer.

### 6.5. Garanties et erreurs

Livraison **au moins une fois**, jamais exactement une fois. Le seul engagement est l'acceptation d'un résultat terminal par génération valide et des effets de publication idempotents. Les jobs P0 sont read-only, donc rejouables. Les actions d'écriture futures exigent un identifiant externe de remédiation, vérification du résultat distant et confirmation avant retry ; aucun retry aveugle.

| Erreur | Retry |
|---|---|
| NETWORK_TIMEOUT, UPSTREAM_429, UPSTREAM_5XX | oui, jusqu'à limite |
| WORKER_LOST, TRANSIENT_STORAGE | oui |
| AUTH_INVALID, TARGET_FORBIDDEN, LOCAL_POLICY_DENIED | non, correction admin |
| SCHEMA_UNSUPPORTED, SCANNER_INCOMPATIBLE | non |
| LIMIT_EXCEEDED, INVALID_INPUT | non par défaut |
| KNOWLEDGE_MISSING | non ; installer bundle puis resoumettre |
| KNOWLEDGE_STALE | scan possible avec avertissement selon profil ; gate inconnu |
| CANCELLED, LEASE_LOST | arrêt ; ne pas publier |

Ne pas transmettre les erreurs brutes des outils ; les expurger. Un crash en milieu de téléchargement ou stockage ne compte pas comme un finding absent.

## 7. Agent Go et exécution sécurisée

### 7.1. Contrat local

```go
type Handler interface {
    Type() string
    Validate(ctx context.Context, job Job, policy LocalPolicy) error
    Execute(ctx context.Context, job Job) (Result, error)
}
type Scanner interface {
    Name() string
    Supports(target Target) bool
    Scan(ctx context.Context, target Target, opts ScanOptions) (ScannerResult, error)
}
```

Go main : charge config stricte → vérifie identité/TLS → démarre heartbeat → sémaphore concurrence → claim → validate → start → exécute sous context deadline → normalise → upload → complete/fail → nettoyage. SIGTERM stop claim, annule ou draine les tentatives dans fenêtre configurable, flush uniquement si lease valide.

Configuration locale (approvisionnée par l'opérateur, indépendante des demandes serveur) :

```yaml
server_url: https://guardian.internal.example
agent_name: zone-int-01
token_file: /run/secrets/guardian_agent_token
tls:
  ca_file: /etc/guardian/ca.pem
  # client_cert_file et client_key_file en production mTLS
concurrency: 2
security:
  allowed_job_types: [connection.verify, repository.discover, repository.scan, image.scan, sbom.rescan]
  allowed_connections: [gitlab-int, artifactory-int]
  allowed_git_hosts: [gitlab.internal.example]
  allowed_registry_hosts: [artifactory.internal.example]
  allow_code_execution: false
  allow_repository_write: false
  allow_production_deploy: false
  upload_raw_reports: false
  max_input_bytes: 536870912
  max_artifact_bytes: 20971520
network:
  offline: true
credentials:
  gitlab-int: /run/secrets/gitlab_read_token
  artifactory-int: /run/secrets/registry_read_token
```

Les noms de connexion locaux sont mappés à des IDs serveur via enrollment/config approuvé ; jamais accès à un fichier selon un chemin fourni par la mission. L'agent refuse si cible non autorisée, même si le serveur la demande. Credentials temporaires ou locaux ; pas de secret dans la réponse complete.

### 7.2. Deux processus/frontières

**Fetcher** : accès réseau limité ; clone/download par commit/digest ; valide types, limites, classification ; enlève les credentials et métadonnées sensibles avant transmission au scanner.

**Scanner** : aucune connexion réseau, aucun secret, utilisateur non-root, FS système RO, workspace input RO et output limité, cgroups CPU/mémoire/pids, profils seccomp/AppArmor, timeout et kill du groupe de processus. Les outils sont épinglés et lancés avec argv construit localement, jamais avec shell.

Le Docker Compose de développement ne constitue pas cette frontière pour du SaaS hostile. Implémenter un exécuteur avec sandbox imposée par infrastructure : par exemple VM jetable ou runtime sandboxé et réseau interdit, piloté via interface d'exécution restreinte. L'agent n'a ni socket Docker hôte, ni mode privileged. Quand ce backend n'est pas disponible, mode démo local réservé aux fixtures de confiance et clairement signalé ; production refuse de traiter des entrées non approuvées. [P] Prouver la séparation fetcher/scanner, la destruction des workspaces et l'absence de fuite de secrets par des tests adversariaux.

### 7.3. Hygiène des entrées

- Git : clone shallow/commit exact, pas de submodule automatique, hooks, LFS, plugins custom ni exécution de scripts. Contrôler config Git locale et protocole HTTPS. Rejeter URLs avec credentials, protocoles file/ssh non configurés.
- OCI : pull depuis registre autorisé sans daemon Docker ; vérifier digest des manifests et blobs, sélectionner plateforme explicitement. Ne jamais démarrer une image cliente.
- Archives : rejet path traversal, chemins absolus, liens externes, device files ; limiter nombre de fichiers, taille décompressée, ratio de compression, temps, profondeur.
- Scanner reports : JSON strict, profondeur et volumétrie limitées, contrôle de media type ; jamais exécution HTML. Secrets expurgés avant upload, y compris logs.
- Nettoyer à la fin, sur crash et au redémarrage ; workspaces 0700 à nom aléatoire. Pas de cache partagé d'entrées clients entre tenants.

## 8. Sécurité multi-tenant et threat model

### 8.1. Menaces et contrôles obligatoires

| Menace | Contrôles | Test |
|---|---|---|
| IDOR/BOLA entre clients | Auth + membership + Policies + RLS + FK composites | Tenant A interroge IDs B : 404, aucune différence utile |
| Agent compromis | Scopes, pool/zone, permissions locales, révocation, egress | Agent A réclame job/artefact B : refus |
| Serveur central compromis | Autorisations agent locales et pare-feu, aucune commande arbitraire | Mission type/host interdit : arrêt |
| Repo/image hostile | Sandbox, entrées traitées comme données, pas de scripts/hooks | Fixture adverse ne sort pas du workspace |
| SSRF par locator/webhook | Allowlist, restrictions DNS/IP, redirects contrôlés, pas d'HTTP libre | Rejeter loopback, métadonnées cloud, DNS rebinding en SaaS |
| Secret dans résultats | Expurgation locale, politique raw off, canary tests | Aucun canary dans DB/objets/logs/response |
| Vol de token | Hash, scope minimum, rotation, expiration, mTLS | Token révoqué : 401 |
| Course lease | Fencing, transactions, idempotence | Job repris, résultat ancien refusé |
| Bundle corrompu/downgrade | Signature, checksums, séquence, compatibilité, activation atomique | Bundle modifié/refusé sans perte du précédent |
| Déni de service | Quotas tenant, tailles, limites fichiers, timeouts, rate limit | Un tenant ne sature pas tous les pools |
| Webhook forgé/rejoué | Signature/secret, identifiant livraison, contrôles provider | Doublon : pas de second job |
| Cache et stockage partagés | Préfixes tenant, contrôle objet, URL temporaire | Accès cross-tenant interdit |
| Compte admin compromis | MFA/SSO P1, journalisation, élévation limitée, revocation | Rotation et révocation testées |
| Dépendance/outil compromis | Pin digest, SBOM, signature, scans, revue supply chain | Upgrade contrôlé et réversible |

Le contrôle SSRF doit fonctionner aussi au moment de la connexion : résoudre A/AAAA, contrôler les destinations, éviter re-résolution non contrôlée, valider chaque redirection ou les désactiver, vérifier TLS/Host, traiter IPv4 mappées IPv6 ; le réseau bloque également les adresses et services non approuvés. En On-Premise les réseaux privés explicitement autorisés sont nécessaires, contrairement au SaaS public. Ne pas autoriser toute plage privée indistinctement.

### 8.2. Isolation PostgreSQL

Toutes les tables tenant sont protégées par RLS (hors catalogues globaux strictement contrôlés). Application utilise rôle `guardian_app` non propriétaire, non superuser, sans BYPASSRLS ni DDL. Les migrations utilisent un rôle distinct. Les tâches globales ne prennent pas le rôle de migration : énumération d'organisations autorisée via table de contrôle minimale, puis transaction tenant par tenant.

```sql
ALTER TABLE applications ENABLE ROW LEVEL SECURITY;
ALTER TABLE applications FORCE ROW LEVEL SECURITY;
CREATE POLICY applications_tenant ON applications
  USING (organization_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (organization_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
```

Contexte : ouvrir transaction → valider membership/identité via service autorisé → `SELECT set_config('app.tenant_id', :tenant_uuid, true)` paramétré → opérations tenant → commit/rollback. TRUE = transaction-local. Toute opération tenant hors transaction, sans contexte, est refusée ou donne zéro ligne. Ne jamais réutiliser un contexte provenant d'une connexion précédente ; test pooling/Horizon. RLS n'empêche pas une injection SQL capable de définir arbitrairement ce contexte : paramétrage, validation et séparation des rôles restent indispensables.

Migrations : FK composites systématiques, rôle applicatif incapable d'altérer politiques, de prendre ownership ou d'effectuer TRUNCATE. Relations et unique constraints n'exposent pas de collisions inter-tenant utiles. Tests avec rôle réel app PostgreSQL, pas SQLite.

### 8.3. Autres plans d'isolation

- Cache Redis : préfixes versionnés `ag:{installation}:{org}:`; ACL réseau, pas d'accès utilisateur direct ; pas de payload sensible dans messages Horizon. Les jobs Horizon portent org_id et identifiant, rechargent les entités sous contexte tenant.
- Object storage : bucket privé, `org/<uuid>/jobs/<job>/attempts/<attempt>/<random>`. Clé générée serveur. URL signée 60 s au maximum après autorisation ; si révocation immédiate requise, proxy téléchargement authentifié. Chiffrement au repos et TLS ; filesystem privé non public.
- Artefacts bruts désactivés par défaut pour secrets et code source. Résultats bruts de vulnérabilité/SBOM traités comme confidentiels (noms de composants révélateurs).
- Secrets serveur : abstraction `SecretProvider`, référence en DB, clé de chiffrement hors DB, version de clé, rotation et réencryption. On-Premise préférer coffre client/credentials locales. Pas de secrets dans git, seeders, logs, traces, queue, exceptions ou URLs.
- Logs/audit : append-only au niveau rôle app ; événements action/identité/objet/résultat/heure/request id. Un administrateur DB reste puissant ; export externe inviolable P1.
- TLS en transit, protection CSRF, CSP UI adaptée, validation stricte, headers sécurité, quotas login et sessions ; pas de compte admin par défaut. SaaS public : MFA admin, isolation d'exécution et audit de sécurité avant ouverture publique (gates, même si SSO général P1).

### 8.4. Rétention et confidentialité (proposition)

| Donnée | Défaut |
|---|---|
| Workspace | fin de tentative, récupération orphelins ≤ 1 h |
| Artefacts staging | 24 h |
| Rapports bruts opt-in | 30 jours |
| Snapshots / findings normalisés | 365 jours |
| Audit / sécurité | 365 jours |
| Logs opérationnels | 30 jours |
| Records idempotence API | 24 h minimum |

Config par organisation/installation avec bornes et exigences contractuelles. Suppression tenant via processus contrôlé ; sauvegardes expirent selon calendrier documenté. Aucun transfert vers un modèle IA, aucun tracking tiers en mode offline. Faire revue juridique avant traitement réel de données clients (contrats, sous-traitants, résidence, obligations et rétention).

## 9. Scanners, normalisation et moteur de risque

### 9.1. Pipeline d'un scan source/image

1. Résoudre le commit/digest, enregistrer provenance (resource, plateforme, ref, date, identité).
2. Télécharger le contenu autorisé sans exécuter le code.
3. Détecter manifests, lockfiles, runtime déclaré, Dockerfile et images de base.
4. Générer SBOM CycloneDX (Syft), valider taille/schéma/version, produire PURL et dépendances quand présentes.
5. Scanner Trivy vulnérabilités à partir de la cible et d'une base locale ; scanner Gitleaks en mode filesystem sur source.
6. Évaluer socles EOL en comparant produit/cycle réellement observé ou déclaré à un catalogue versionné.
7. Normaliser, expurger, enregistrer la couverture, uploader artefacts autorisés, envoyer résultat.
8. Serveur déduplique et publie les observations, réévalue politiques pertinentes et notifie.

Profils : source-standard-v1 (Syft + Trivy FS + Gitleaks + EOL), image-standard-v1 (Syft + Trivy image/archive + EOL), sbom-rescan-v1 (Trivy SBOM sur formats/sources supportés, EOL). Tous obligatoires pour la couverture du profil ; un scanner peut indiquer unsupported avec justification visible.

### 9.2. Adaptateurs

| Outil | Entrée | Sortie | Règles |
|---|---|---|---|
| Syft | workspace ou OCI archive | CycloneDX JSON | Désactiver enrichissement réseau ; version/format vérifiés |
| Trivy | filesystem/OCI archive/SBOM | JSON | DB locale valide ; vulnérabilités OS/app selon scope ; aucune auto-update |
| Gitleaks | répertoire source | JSON expurgé | Règles locales ; aucune transmission de secret détecté ; historique Git exclu P0 |
| Détecteur EOL | manifests/Dockerfile/inventaire | JSON interne | Version exacte si disponible, sinon cycle et confiance réduite |

Exemples argv de référence (vérifier les flags contre les binaires épinglés en phase 0, ne pas copier aveuglément une commande d'une autre version) :

```bash
syft dir:/input/repository -o cyclonedx-json=/output/sbom.json
trivy fs --scanners vuln --skip-db-update --skip-java-db-update \
  --skip-check-update --offline-scan --format json \
  --output /output/trivy.json /input/repository
gitleaks dir /input/repository --redact=100 --report-format json \
  --report-path /output/gitleaks.json --exit-code 0
```

La commande Trivy image/archive et SBOM est définie par le spike versionné ; compléter les options sans téléchargement implicite. Ne pas déduire « aucun secret » du code retour seul : vérifier rapport attendu, validité JSON et status de l'outil. Les codes signalant des findings ne sont pas des erreurs techniques ; les distinguer selon version. Un outil qui plante ou retourne un JSON invalide ne produit pas un rapport propre.

Taille max initiale rapport 20 Mio, output/log tronqués et marqués, 100 000 composants maximum configurable. Parser streaming si nécessaire. Définir schémas, golden fixtures issues des versions pinned et tests de régression à chaque mise à jour.

### 9.3. Identité des composants et findings

Composant : PURL normalisé + version + qualifiers, ou identité écosystème/name/version/architecture si PURL manquant. Ne pas comparer toutes les versions avec SemVer : utiliser RPM/DPKG, semver npm, Composer, etc. Comparaison et appariement vulnérabilité délégués au scanner.

Empreinte finding :
- CVE : hash(resource scope + classe + identifiant advisoire canonique + identité composant + emplacement logique si nécessaire). Alias CVE/GHSA/OSV fusionnés seulement avec correspondance explicite. Pas de fusion par description.
- EOL : hash(resource scope + produit + cycle).
- Secret : hash resource/scope/rule/path/position stable ou fingerprint expurgé ; ne jamais hacher un secret brut non salé. Ne jamais conserver la valeur, même en clair dans rapport natif.
- Config P1 : hash(rule + target + logical location).

Les versions corrigées sont des indications scanner, pas une garantie de compatibilité. Une CVE dans une dépendance n'est pas nécessairement exploitable. Afficher sévérité source, fix disponible, environnement, confiance, date, catalogue et preuve. Une absence n'est jamais traitée comme preuve quand scanner/écosystème non couvert.

### 9.4. Cycle de vie

- Nouveau finding → open.
- Même risque observé → observation ajoutée, last_seen_at mis à jour.
- Disparition dans scan complet, comparable, plus récent, et scope couvert → resolved.
- Scan partial/error/unknown → conserver état précédent, ajouter état de couverture inconnu.
- Exception approuvée avec motif, échéance et auteur → suppressed (toujours visible et mesuré), expiration → open si risque non résolu.
- Si une image encore déployée est affectée, la correction dans Git ne change pas le risque de production ; nouveau digest + preuve de déploiement + scan valide requis.

### 9.5. Priorisation P0

Pas de score artificiellement précis. Niveaux de priorité P0 (urgent), P1 (élevé), P2 (planifié), P3 (surveillance), distincts des phases projet.
- P0 : exploit connu via catalogue KEV et version affectée avec preuve valable dans un environnement critique/exposé, ou secret potentiellement privilégié confirmé par preuve autorisée (jamais test usage du secret).
- P1 : criticité scanner critique/haute, preuve d'artefact prod, ou runtime EOL en prod.
- P2 : sévérité moyenne, EOL à horizon ≤ 90 jours, findings source non bloquants selon politique.
- P3 : faible/informatif.

Exposition et usage effectif sont souvent inconnus : afficher unknown, ne jamais réduire automatiquement la priorité sur cette base. Catalogue KEV optionnel ; inconnu ≠ false. EPSS, reachability et analyse de logique métier sont P1+. Un override manuel est motivé et audité.

### 9.6. Surveillance sans rescanner tout le code

Planifier :
- Push/tag/webhook autorisé : nouveau scan source ou image si nouvel immutable_ref.
- Import bundle : lancer `sbom.rescan` pour snapshots courants compatibles, dédupliqués par snapshot+bundle+profil. Prioriser prod.
- Si SBOM insuffisante pour écosystème : planifier rescan cible ; résultat unknown en attendant.
- Réconciliation quotidienne des connexions et snapshots/deployments autorisés ; fréquence par tenant, jitter.
- Vérification quotidienne EOL catalogue.
- Alertes transitions open/gravité/priorité/fraîcheur, regroupées ; retries et quota.

MVP : Trivy comme moteur de correspondance. Dependency-Track, OSV/Grype sont des adaptateurs P1 évalués sur qualité, coût et mode offline ; ne pas réimplémenter moteur de ranges vulnérables sans nécessité. Conserver la version de catalogue par scan.

## 10. Connecteurs et collecte

### 10.1. Interface et stratégie

Côté Go :
```go
type Connector interface {
    Kind() string
    Verify(ctx context.Context, connection Connection) (Verification, error)
    Discover(ctx context.Context, connection Connection, page Page) (DiscoveryPage, error)
    Resolve(ctx context.Context, connection Connection, resource Resource, ref string) (ImmutableRef, error)
}
```

Séparer `GitFetcher` et `OCIFetcher`. Un connecteur ne crée ni déploiement ni write Git au MVP. Pagination, timeout, backoff respectant Retry-After, contrôle de taille et de redirect. En mode hybride, connexions privées et tokens au niveau agent ; aucune résolution de URL interne par Laravel SaaS.

### 10.2. GitLab Self-Managed (priorité entreprise)

- Paramètres : instance HTTPS, groupe/projets autorisés, pool de zone, token de projet/groupe en lecture seule, certificat CA local.
- Découverte paginée via API v4 projects/groups ; whitelist du groupe et de sous-groupes approuvés ; conserver ID fournisseur stable (pas le nom uniquement).
- Vérifier `read_api`, `read_repository` et selon besoin `read_registry`, scopes ajustés aux opérations réelles. Disponibilité des types de tokens/permissions selon instance et licence à vérifier.
- Résoudre branche/tag en commit ; clone via HTTPS token transmis au mécanisme de credential sans présence dans la ligne de commande ou URL persistée.
- Webhooks push/tag/pipeline facultatifs : secret, déduplication, filtre connexion et projet, ne pas exécuter le contenu du webhook. En environnement fermé, polling local sans webhook entrant.
- Version cible pilote : GitLab CE 18.x, notamment 18.1.5 si disponible dans le laboratoire ; ne pas dépendre d'une fonction Premium sans fallback.

### 10.3. GitHub App

- GitHub.com : app dédiée, installation sélectionnée par client, permission Contents read et Metadata read ; permissions supplémentaires uniquement si nécessaire.
- Backend broker conserve clé privée de GitHub App dans secret store ; génère token d'installation de courte durée avec dépôt/permissions minimaux, transmis à un fetcher autorisé uniquement pour la mission. Ne jamais l'inclure dans un payload persistant. En SaaS, provisionner un agent par tenant.
- Validation de l'état de retour d'installation, lien organisation/dépôts, suspension/uninstall → désactiver connexion et annuler jobs associés.
- GitHub Enterprise Server : compatibilité P1 selon version.
- Webhook signature sur raw body, delivery ID unique, URLs reçues non utilisées directement comme cibles.

### 10.4. Registre OCI (Artifactory/Nexus/GitLab)

Support initial OCI/Docker Distribution : authentification lecture, liste des repositories/tags si API et permissions le permettent ; sinon repos déclarés manuellement. Résoudre tag → manifest digest ; manifest list/index → digest et plateforme ; conserver les deux. Vérifier digest des blobs téléchargés ; scanner archive locale via adaptateur. Ne pas monter socket Docker.

Artifactory : URL registry spécifique et token lecture scoped ; la découverte Artifactory spécifique (AQL, métadonnées propriétaires) est P1. Ne pas exiger d'accès administrateur du registry.

### 10.5. Runtime et CI

MVP : pipeline publie digest après déploiement ou remonte déclaration manuelle. Les preuves sont clairement libellées declared/ci_attested/observed. Une attestation de build ne prouve pas qu'un environnement exécute l'image. Le gate pré-déploiement évalue un candidat, puis un second rapport confirme la version déployée.

P1 : collecteur Swarm sur zone de gestion (pas agent générique avec socket Docker). Collecteur expose seulement lecture des services/tasks, digests, labels OCI et date, sans secrets/env/configs. Interface restreinte sur identité dédiée, réseau contrôlé. Kubernetes : service account list/get deployments/pods avec scope par namespace et lecture digest imageID ; pas de secrets, exec, write.

Les labels standard OCI (`org.opencontainers.image.revision`, source, version) et métadonnées CI permettent le rapprochement. En cas d'image sans digest constaté ou source ambiguë → unknown ; ne pas fabriquer de relation.

### 10.6. CLI Go et intégration GitLab

`guardian-cli` partage contrats, clients et scanners. Commandes cible :

```text
guardian-cli version
guardian-cli sbom submit --file sbom.cdx.json --resource UUID --commit SHA
guardian-cli deployment report --file deployment.json
guardian-cli policy evaluate --application UUID --environment UUID --deployment UUID --format json
guardian-cli scan --profile source-standard-v1 --input /workspace --format json
guardian-cli diagnosis
guardian-mirror verify --file bundle.tar.zst
guardian-mirror import --file bundle.tar.zst
```

CLI scans locaux ne exécutent pas le code et doivent respecter l'environnement d'isolation CI ; le même parseur et format que l'agent. Tokens dans variables masquées/protégées ou fichier secret. Sorties structurées : stdout JSON, stderr diagnostic expurgé ; codes 0 PASS/opération réussie, 1 FAIL policy, 2 UNKNOWN ou couverture insuffisante, 3 erreur technique/auth, 130 interruption.

Exemple de job à intégrer **après** implémentation de la CLI et configuration des identifiants projet :

```yaml
guardian_policy:
  stage: security
  image: $GUARDIAN_CLI_IMAGE # digest épinglé, registry interne si offline
  script:
    - >
      guardian-cli policy evaluate
      --application "$GUARDIAN_APPLICATION_ID"
      --environment "$GUARDIAN_ENVIRONMENT_ID"
      --deployment "$GUARDIAN_CANDIDATE_ID"
      --format json > guardian-policy.json
  artifacts:
    when: always
    paths: [guardian-policy.json]
  allow_failure: false
```

Ce job suppose qu'un candidat a été créé via API/CLI avec les preuves de build avant évaluation ; ne pas utiliser l'ID d'une ancienne release. L'organisation définit fail-closed pour prod ; possibilité informatif en dev. AppGuardian n'exécute ni ODE ni le pipeline de déploiement client.

## 11. Moteur de politiques

Politique versionnée, éditée en UI ou JSON, règles typées (pas de langage script arbitraire). Exemple :

```json
{
  "scope":{"environment_kinds":["prod"]},
  "rules":{
    "require_sbom":true,
    "require_supported_runtime":true,
    "max_critical_findings":0,
    "max_known_exploited_findings":0,
    "max_secret_findings":0,
    "max_knowledge_age_hours":72,
    "max_scan_age_hours":168,
    "require_deployment_evidence":"ci_attested",
    "allow_exceptions":true
  },
  "unknown_behavior":"block"
}
```

Evaluation : valider app/env/candidat et policy scope ; sélectionner preuves exactes (digest/commit, plateforme, scan et version de politique), considérer exception en cours de validité seulement, calculer chaque règle PASS/FAIL/UNKNOWN avec evidence refs et détails. Priorité verdict FAIL > UNKNOWN > PASS. Plusieurs politiques applicables : évaluées séparément, verdict agrégé le plus restrictif, jamais une règle d'une politique moins stricte qui écrase une autre.

| Exemple de règle | PASS | FAIL | UNKNOWN |
|---|---|---|---|
| max critical | scan complet frais, compteur ≤ limite | dépassement avec preuve | scan absent/incomplet/périmètre non couvert |
| SBOM requise | SBOM valide liée à snapshot exact | absence de SBOM alors que preuve d'inventaire exige une SBOM | inventaire/digest inconnu |
| Runtime supporté | catalogue valide, version/cycle supporté | cycle EOL vérifié | version/catalogue inconnu |
| Knowledge freshness | bundle connu, âge ≤ seuil, non expiré | âge > seuil ou expiré | pas de base |
| Déploiement | preuve au niveau requis | preuve présente mais de niveau insuffisant | preuve absente |

Si une preuve fiable démontre une violation même en présence de scan partiel, FAIL. L'absence de violation dans une analyse partielle reste UNKNOWN. Enregistrement de toutes les preuves et date du verdict ; résultat non transférable à un nouveau digest. Le gate doit être réévalué en cas de nouveau bundle, expiration exception, changement policy ou délai dépassé.

## 12. Fonctionnement offline et supply chain des connaissances

### 12.1. Trois flux distincts

1. **Connaissances sécurité** : DB Trivy, catalogue EOL, KEV, règles Gitleaks, métadonnées.
2. **Distribution logiciel AppGuardian** : images OCI par digest, migrations, signatures, manifest compat.
3. **Dépendances applicatives** : Artifactory/Nexus internes ; pas nécessaires pour scan statique selon couverture ; futures mises à jour nécessiteront miroirs npm/Composer/etc.

Un air-gap ne peut pas découvrir une CVE publiée après la dernière importation. L'UI affiche explicitement âge, sources, date d'émission, date d'expiration et dernière tentative. Aucun fallback Internet ou télémétrie implicite.

### 12.2. Format bundle v1

```text
guardian-knowledge-0000042.tar.zst
  manifest.json
  manifest.sig
  payload/trivy/db.tar.gz
  payload/trivy/java-db.tar.gz      # seulement si support Java activé
  payload/gitleaks/rules.toml
  payload/catalog/eol.json
  payload/catalog/kev.json
  licenses/
```

Manifest exemple (checksums fictifs) :

```json
{
  "schema_version":1,
  "bundle_id":"bundle-20270101-001",
  "sequence":42,
  "issued_at":"2027-01-01T04:00:00Z",
  "expires_at":"2027-01-08T04:00:00Z",
  "signing_key_id":"knowledge-2027-a",
  "compatibility":{"agent_protocol":[1],"scanner_versions":{"trivy":["<pinned-version>"]}},
  "files":[
    {
      "path":"payload/catalog/eol.json",
      "sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size_bytes":12345,
      "source":"https://endoflife.date/",
      "source_updated_at":"2027-01-01T03:00:00Z"
    }
  ]
}
```

Exemple abrégé : le manifest réel couvre **tous** les fichiers payload/licences, chacun par taille/SHA. Signature Ed25519 des octets exacts de manifest.json (pas de resérialisation), clé publique intégrée au trust store installation ; clé de signature hors du serveur de distribution. Signature ne prouve pas à elle seule la qualité des données sources. Rotation via nouvelle clé approuvée par procédure locale et signatures croisées ; aucune clé librement fournie par le bundle lui-même.

### 12.3. Collecte et activation

Mirror connecté télécharge depuis sources autorisées, vérifie intégrité et compatibilité, construit un bundle déterministe, exécute scans smoke sur fixtures, signe via service réservé, publie en HTTPS ou export fichier. Le composant connecté est distinct de l'importateur interne.

Import :
1. Limiter archive compressée (défaut 2 Gio), taille décompressée (défaut 8 Gio), nombre de fichiers, ratio et noms ; extraire en staging isolé, sans suivre liens.
2. Vérifier signature, manifest schéma, digest/tailles, couverture exacte des fichiers, dates, version des scanners.
3. Rejeter clé inconnue, corruption, bundle futur aberrant, séquence inférieure/égale non identique, incompatible, expiré. Réimport même hash = idempotent.
4. Installer dans répertoire immutable par bundle, valider scanner de référence sur fixture ; transaction DB activation et publication.
5. Agent télécharge copie depuis serveur interne, vérifie lui-même signature/compatibilité, prépare répertoire versionné et activation atomique. Un job garde une version fixée jusqu'à la fin.
6. Si crash ou échec, conserver version active précédente ; ne pas afficher freshness à jour. Quarantaine et audit.
7. Rollback explicite administrateur vers bundle précédent approuvé, journalisé et signalé comme ancien ; séquence maximale acceptée conservée pour éviter downgrade silencieux.

Restaurer une sauvegarde nécessite vérifier au redémarrage le dernier bundle accepté et la fraîcheur ; procédure de réconciliation du compteur anti-rollback. Un environnement sans horloge fiable doit être déclaré indisponible pour les évaluations dépendantes des dates.

Configuration : offline = aucun accès Internet configuré au niveau firewall, pas seulement options CLI ; règles et DB mises à disposition localement. Un fetch de dépôt/registry privé est autorisé via réseau dédié. Précharger les images OCI, CA, outils, bases ; aucune dépendance package manager téléchargée pendant une analyse.

### 12.4. Tests air-gap

Run sur réseau interdit Internet avec faux GitLab/registry locaux : installation, enrollment, discovery, scan complet, ingestion, notification locale, politique ; import bundle signé v2, rescan, changement finding ; capture egress et DNS prouvant zéro requête externe. Test d'archive malformée, signature invalide, rollback, bundle périmé, manque DB/rules. Un échec désactive le verdict PASS, pas nécessairement toute visibilité.

## 13. Interface Vue / Quasar

### 13.1. Navigation

| Route UI | Écran et données |
|---|---|
| /login | Connexion, erreurs génériques, session |
| /o/:org/overview | Nombre d'apps, risques par état, non conformes, inconnues, fraîcheur |
| /o/:org/applications | Recherche, filtres, pagination, propriétaire, zone/exposition |
| /o/:org/applications/:id | Résumé, environnements, ressources, scans, composants, findings, politiques |
| /o/:org/findings | Priorité, gravité, preuve, version affectée, fix, statut |
| /o/:org/findings/:id | Historique, couverture, source, exception et audit |
| /o/:org/discovery | Connexions, candidats, rattachement explicite |
| /o/:org/agents | Pools, zones, heartbeat, version, capacité, enrollment/révocation |
| /o/:org/jobs | États, tentatives, durée, retries, erreurs expurgées |
| /o/:org/policies | Versions, règles, simulation, verdict et preuve |
| /o/:org/knowledge | Dernier bundle, date, sources, périmètre, import/état |
| /o/:org/settings | Membres, notifications, rétention, tokens CI, audit |

Premier parcours administrateur : créer zone/pool → générer token → installer agent → connexion Git/OCI → discovery → rattacher application → lancer scan → consulter inventaire et findings → définir policy → intégrer CLI.

SaaS public : onboarding GitHub et application sans étapes agent visibles ; Vue reçoit seulement le statut de provisionnement. Une installation On-Premise ne doit pas afficher d'étape exigeant un compte cloud.

### 13.2. Présentation du risque

Pour chaque application, trois colonnes séparées Source / Build / Runtime (versions, preuve, dernière analyse). Afficher explicitement « Non observé » quand pas de preuve runtime, « Analyse partielle », « Données périmées » et « Non évalué ». Ne pas colorer unknown en vert. Pas de score de sécurité absolu dans le MVP. Cartes de synthèse ouvrent la liste filtrée correspondante.

Pinia pour session/org, état transitoire et filtres ; requêtes API centralisées avec CSRF, timeout, refresh adapté ; aucune autorisation frontend ne remplace le backend. Pour polling jobs, backoff et arrêt quand terminal. Pagination côté serveur et pas de download automatique de rapport brut. Accessibilité clavier, mobile, contrastes et i18n FR/EN (FR initial).

## 14. Packaging, Docker Compose et exploitation

### 14.1. Livrables

Images signées/digests :
- `guardian/server` : PHP CLI/FPM ou serveur HTTP Laravel durci, artisan, workers Horizon et scheduler via entrypoints distincts.
- `guardian/web` : build statique Quasar servi par frontal HTTP, proxy same-origin API et auth.
- `guardian/agent` : Go, fetcher/executor client et outils nécessaires selon profil ; runtime sandbox prod séparé.
- `guardian/cli` : Go et scanners optionnels, CI.
- `guardian/mirror` : collecte/import (rôles distincts au déploiement).

Build multi-stage avec locks, SBOM des propres images, signatures, non-root, bases minimales. Livrer compose, scripts init/update/backup/restore/diagnose, documentation des secrets, fichier de versions et exemples de config. Déploiements reproductibles et mirroring vers registry client.

### 14.2. Docker Compose de référence (pilote On-Premise)

Extrait cible à implémenter ; **les images, entrypoints, healthchecks et commandes Artisan ci-dessous sont des contrats de livraison du produit, pas des images existantes ou une installation testée**. Construire d'abord les images et les épingler dans `.env.release`. Le serveur expose son HTTP interne 8080, le frontal 8080 vers le proxy TLS client. Pour l'accès direct, ajouter frontal TLS et certs locaux. Aucun service DB/Redis n'est publié. Ajouter backend sandbox de production validé séparément ; le compose de référence seul n'autorise pas du code/archives non fiables en SaaS.

```yaml
# deploy/compose.yaml
name: appguardian
x-server-env: &server-env
  APP_ENV: production
  APP_DEBUG: "false"
  APP_URL: ${GUARDIAN_URL:?required}
  DB_CONNECTION: pgsql
  DB_HOST: db
  DB_PORT: "5432"
  DB_DATABASE: guardian
  DB_USERNAME: guardian_app
  DB_PASSWORD_FILE: /run/secrets/db_app_password
  APP_KEY_FILE: /run/secrets/app_key
  REDIS_HOST: redis
  REDIS_PASSWORD_FILE: /run/secrets/redis_password
  QUEUE_CONNECTION: redis
  SESSION_DRIVER: database
  CACHE_STORE: redis
  GUARDIAN_STORAGE_DRIVER: private-filesystem
  GUARDIAN_STORAGE_PATH: /var/lib/guardian/artifacts
  GUARDIAN_NETWORK_MODE: ${GUARDIAN_NETWORK_MODE:-airgap}

x-server-base: &server-base
  image: ${GUARDIAN_SERVER_IMAGE:?use pinned digest}
  environment: *server-env
  secrets: [db_app_password, redis_password, app_key]
  volumes:
    - artifacts:/var/lib/guardian/artifacts
  networks: [backend]
  restart: unless-stopped
  read_only: true
  tmpfs: [/tmp, /app/storage/framework]
  security_opt: [no-new-privileges:true]
  cap_drop: [ALL]

services:
  db:
    image: ${POSTGRES_IMAGE:?use pinned digest}
    environment:
      POSTGRES_DB: guardian
      POSTGRES_USER: guardian_bootstrap
      POSTGRES_PASSWORD_FILE: /run/secrets/db_bootstrap_password
    secrets: [db_bootstrap_password]
    volumes: [postgres_data:/var/lib/postgresql/data]
    networks: [backend]
    restart: unless-stopped
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U guardian_bootstrap -d guardian"]
      interval: 10s
      timeout: 5s
      retries: 10

  redis:
    image: ${REDIS_IMAGE:?use pinned digest}
    # entrypoint wrapper creates a private config/ACL from mounted secret
    command: ["guardian-redis-start"]
    secrets: [redis_password]
    volumes: [redis_data:/data]
    networks: [backend]
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "guardian-redis-health"]
      interval: 10s
      timeout: 5s
      retries: 10

  migrate:
    image: ${GUARDIAN_SERVER_IMAGE:?required}
    command: ["guardian-migrate"]
    environment:
      <<: *server-env
      DB_USERNAME: guardian_migrator
      DB_PASSWORD_FILE: /run/secrets/db_migrator_password
    secrets: [db_migrator_password, redis_password, app_key]
    networks: [backend]
    depends_on:
      db: {condition: service_healthy}
    profiles: [maintenance]
    restart: "no"

  api:
    <<: *server-base
    command: ["guardian-http"]
    networks: [backend, edge]
    depends_on:
      db: {condition: service_healthy}
      redis: {condition: service_healthy}
    healthcheck:
      test: ["CMD", "guardian-api-health"]
      interval: 15s
      timeout: 5s
      retries: 5

  horizon:
    <<: *server-base
    command: ["php", "artisan", "horizon"]
    depends_on:
      db: {condition: service_healthy}
      redis: {condition: service_healthy}
    stop_grace_period: 60s

  scheduler:
    <<: *server-base
    command: ["php", "artisan", "schedule:work"]
    depends_on:
      db: {condition: service_healthy}
      redis: {condition: service_healthy}

  web:
    image: ${GUARDIAN_WEB_IMAGE:?use pinned digest}
    ports:
      - "127.0.0.1:8080:8080"
    environment:
      GUARDIAN_API_UPSTREAM: http://api:8080
    networks: [edge]
    restart: unless-stopped
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    depends_on:
      api: {condition: service_healthy}

networks:
  backend: {internal: true}
  edge: {internal: true}

volumes:
  postgres_data:
  redis_data:
  artifacts:

secrets:
  db_bootstrap_password: {file: ./secrets/db_bootstrap_password}
  db_migrator_password: {file: ./secrets/db_migrator_password}
  db_app_password: {file: ./secrets/db_app_password}
  redis_password: {file: ./secrets/redis_password}
  app_key: {file: ./secrets/app_key}
```

Précisions indispensables :
- `REDIS_IMAGE` est une image dérivée épinglée contenant les wrappers annoncés. Les secrets `*_FILE` sont lus par entrypoints/secret provider développés, pas des variables Laravel natives. Générer une vraie clé APP_KEY compatible Laravel. Les scripts ne doivent jamais imprimer les secrets.
- Le bootstrap crée les rôles `guardian_migrator`, `guardian_app`, éventuels rôles service catalogue et grants minimaux. Exécuter script SQL paramétré via secret store local avant migration. Le rôle bootstrap n'est jamais monté dans API/Horizon.
- Volumes avec UID/GID adaptés au non-root ; filesystem privé utilisable seulement sur un hôte. En HA/SaaS, passer à un stockage objet privé ; serveur API et workers partagent le même environnement logique via adapter.
- Frontal TLS externe sur l'hôte ou réseau approuvé ; vérifier host et trusted proxies. Les réseaux Compose internes sont une première mesure de cloisonnement, pas une preuve d'air-gap ; appliquer et tester règles pare-feu / egress. Le profil SaaS connecté ajoute réseau d'intégration et worker broker dédié sans ouvrir DB.
- `guardian-migrate` utilise verrou advisory et migrations contrôlées ; l'API readiness refuse un schéma incompatible. Ne jamais démarrer la nouvelle version API avant la fin migration validée.
- Notifications locales via SMTP/webhook approuvé nécessitent réseau optionnel explicitement autorisé. L'UI continue à fonctionner sans SMTP.
- Agent sur autre hôte : serveur HTTPS interne accessible ; pas besoin de rejoindre réseau backend.
- Vérifier santé des services, arrêt propre et persistance ; pas de mot de passe par défaut. Ne pas partager le dossier secrets avec une image build.

### 14.3. Compose agent distant

```yaml
# deploy/compose.agent.yaml
services:
  agent:
    image: ${GUARDIAN_AGENT_IMAGE:?use pinned digest}
    command: ["guardian-agent", "run", "--config", "/etc/guardian/agent.yaml"]
    volumes:
      - ./agent.yaml:/etc/guardian/agent.yaml:ro
      - ./ca.pem:/etc/guardian/ca.pem:ro
      - agent_state:/var/lib/guardian
    secrets:
      - guardian_agent_token
      - gitlab_read_token
      - registry_read_token
    restart: unless-stopped
    read_only: true
    tmpfs: [/tmp]
    security_opt: [no-new-privileges:true]
    cap_drop: [ALL]
    pids_limit: 128
    mem_limit: 2g
    cpus: 2.0
volumes:
  agent_state:
secrets:
  guardian_agent_token: {file: ./secrets/agent_token}
  gitlab_read_token: {file: ./secrets/gitlab_read_token}
  registry_read_token: {file: ./secrets/registry_read_token}
```

Agent_state protège identité et cache bundle ; permissions strictes. Pour rotation token, utiliser stockage de credentials écrivable protégé (ou mise à jour par opérateur du secret monté RO). L'enrollment initial se fait via commande interactive/one-shot qui crée ce secret à l'emplacement approuvé. Ce conteneur ne lance pas des conteneurs via socket Docker ; intégrer executor restreint externe/VMI ou sandbox validée. Pas de fallback non isolé en prod.

### 14.4. Procédures à construire

```text
make doctor          # versions, environnement, prérequis
make bootstrap       # secrets locaux et rôles DB, idempotent sans rotation implicite
make build           # images avec versions.lock
make up              # DB/Redis, bootstrap/migrate explicites, API/UI/workers
make test            # unit + feature + agent
make test-contract
make test-e2e
make test-airgap
make smoke
make backup
make restore-check
```

Offline : sur station connectée, exporter images OCI/digests, contrats et bundle signé ; contrôler le transfert selon procédure du client ; sur site, importer dans registry privé ou runtime local et configurer `.env.release` ; lancer bootstrap/migrate puis services, installer agent, importer bundle et smoke. Aucune commande ne télécharge d'Internet à l'installation offline.

### 14.5. Sauvegardes, upgrades et reprise

MVP propositions RPO 24 h, RTO 4 h (à vérifier en test de restauration). PostgreSQL backup chiffré, WAL/PITR P1 selon exigence ; stockage objets/artifacts et config/identités sauvegardés de façon cohérente, sauvegardes des clés séparées et protégées. Redis non source de vérité ; outbox et jobs PostgreSQL permettent reconstruction. Sauvegarder audit, catalogue actif et état de séquence offline.

Runbook :
1. Stopper scheduler, maintenance API, drainer/annuler agents ; sauvegarde DB et artefacts.
2. Vérifier version schema/digests/signatures, déployer migration contrôlée ; test smoke puis réouverture.
3. En échec, ne pas appliquer un downgrade DB arbitraire : restauration coordonnée ou migration corrective selon ADR. Garder ancien binaire compatible pendant upgrade.
4. Reprise après crash : expire leases, replay outbox, suppression staging, reconnect agents.
5. Tests restauration réguliers dans une instance isolée ; vérifier tenant isolation, signatures, inventaire, jobs et capacité à réenroller; éviter d'envoyer notifications réelles depuis instance de restore.

## 15. Planification, observabilité et objectifs non fonctionnels

### 15.1. Laravel Scheduler / Horizon

| Tâche | Fréquence | Garantie |
|---|---|---|
| GuardianSweepLeases | 10 s | verrou/transaction DB, idempotent |
| GuardianPromoteRetries | 10 s | échéance, locks |
| GuardianPlanScheduledScans | 1 min | UQ idempotence par fenêtre/ressource/profil |
| GuardianOutboxDispatch | 5 s ou worker dédié | au moins une fois, consommateurs idempotents |
| GuardianAgentStatus | 30 s | derivation last_seen_at |
| GuardianEvaluateEOL | quotidien | bundle_version, écosystème compatible |
| GuardianExpireExceptions | 1 min | recalcul politique |
| GuardianRetention | quotidien | batch limité, audit |
| GuardianKnowledgeRescan | après import | dédupe snapshot+bundle+profil |

Pour chaque tâche globale, traiter tenants via contexte distinct. Les Redis queues `default`, `ingestion`, `policy`, `notifications` gèrent seulement le travail Laravel. Le retry Horizon n'est pas le retry agent : ne pas créer un double mécanisme de vérité. Les verrouillages scheduler (par exemple onOneServer) nécessitent cache partagé, mais les transactions DB doivent garantir la correction même si deux schedulers tournent.

### 15.2. Métriques, logs et états de santé

- HTTP liveness API ; readiness DB/Redis/schema/catalogue (catalogue absent est état degraded, pas nécessairement API indisponible).
- `guardian_jobs_pending`, `guardian_job_duration_seconds`, `guardian_lease_expirations_total`, taux erreurs par type, agents offline, âge de base, retard ingestion/outbox, nombre de findings ouverts agrégés, latence API, taille artefacts.
- Logs JSON corrélés request/job/attempt/agent, sans tokens ni secrets. Labels métriques bornés (pas de UUID de tenant/job à forte cardinalité) ; accès Prometheus interne seulement.
- Alertes opérationnelles : backlog ancien, agents perdus, échecs import, stale knowledge, erreurs stockage, DB presque pleine, sauvegarde manquante. Notifications utilisateur in-app d'abord, SMTP/webhook ensuite ; dédupe, rate limit, pas de données sensibles dans email.
- Tableaux exploitation et endpoints santé : protégés, détails internes jamais exposés au public.

### 15.3. SLO et sizing de départ [H]

Hypothèses pilote, pas garanties commerciales : 50 applications, 200 ressources, 5 agents, 2 jobs parallèles par agent, 50 scans/jour, 500 000 composants/snapshots cumulés. Server 4 vCPU/8 Gio, PostgreSQL 4 vCPU/8-16 Gio selon volume, agent 2-4 vCPU/4 Gio (limites selon outils), stockage 100 Gio initial. Ajuster sur mesure réelle.

Critères de charge de laboratoire : 10 utilisateurs concurrents, p95 endpoints paginés < 500 ms (hors scan/download), claim p95 < 500 ms quand job éligible et hors long polling ; observation de 1000 jobs synthétiques sans perte de résultat accepté ; 5 agents simultanés ; ingestion de 50 SBOM de 1000 composants ; taux de conflits/race non autorisés = 0. Mesurer sur configuration documentée, pas de promesse universelle. Perf scan et tailles calculées par fixture ; dépasser quota → résultat explicite, pas de blocage global.

## 16. Tests et qualité

### 16.1. Niveaux

| Niveau | Outils et contenu |
|---|---|
| Unit backend | PHPUnit/Pest : policy, fingerprints, validations, transition states, time calculations |
| Feature/API | Laravel + vrai PostgreSQL/Redis : RBAC, enrollment, catalogues, findings, jobs et artefacts |
| Unit Go | go test, fake clock, httptest, parsing fixtures, policy locale, retry, cancellation |
| Race Go | go test -race ./... sur concurrence worker et lease |
| Contract | OpenAPI validation, JSON Schema fixtures, tests croisés Go/PHP/TS |
| Frontend | Vitest + Vue test utils : affichages unknown/stale, routes, accessibilité |
| E2E | Playwright sur stack Compose, fixture Git et registry locaux |
| Sécurité | Tests tenants/RLS, tokens, SSRF, archives, secrets et sandbox |
| Offline | Réseau sans egress Internet, bundle update et attestations de non-sortie |
| Performance | k6 ou équivalent, charge fixe, résultats enregistrés |
| Recovery | Chaos ciblé : kill agent, DB/network, restore, outbox, double livraison |

Utiliser fake clock pour tests leases plutôt que sleeps arbitraires ; test intégration avec vrai verrou PostgreSQL simultané. Fixtures CVE/advisories figées et clairement labellisées SYNTHETIC ; aucun scan d'une cible externe non autorisée. Golden JSON natifs scanners + schéma normalisé, versions lockées. Tests des migrations sur DB vierge et jeu de données version N-1.

### 16.2. Matrice d'acceptation (exigences bloquantes)

| ID | Given / When / Then |
|---|---|
| AC-01 | Deux organisations avec UUID app identiques dans payload ; utilisateur A tente toutes lectures/écritures B → 404/refus ; DB et stockage inchangés. |
| AC-02 | Connexion PostgreSQL app sans contexte → zéro ligne/refus ; transaction A puis B sur même connexion → aucun contexte résiduel. Requête FK cross-org → rejet. |
| AC-03 | Token enrollment à usage unique ; deux requêtes simultanées → une seule identité ; token expiré/révoqué → refus. |
| AC-04 | Deux agents compatibles réclament même job simultanément → une seule tentative pour génération 1. Agent d'un autre pool → aucun claim. |
| AC-05 | Agent A disparaît après claim ; expiration puis retry ; B obtient génération 2 ; complete A → 409, artefacts A non publiés. |
| AC-06 | Heartbeat à temps → lease renouvelé jusqu'au hard deadline ; après deadline aucun renouvellement ; cancel → arrêt et job cancelled sans réattribution. |
| AC-07 | Complete reçu deux fois exactement → même receipt et un seul effet ; contenu différent pour même tentative → 409. Crash entre commit et publication → outbox rejouée une fois au niveau effet. |
| AC-08 | Mission avec commande arbitraire, chemin interdit, hôte hors allowlist ou schema inconnu → refus local ; pas de processus lancé. |
| AC-09 | Git fixture npm/Composer et image OCI fixture → SBOM et findings normalisés liés au commit/digest correct ; outils versionnés affichés. |
| AC-10 | Scanner timeout/rapport invalide/absence DB → couverture PARTIAL/ERROR, aucun finding abusivement résolu et aucun PASS. |
| AC-11 | Mise à jour lockfile corrige risque source mais prod digest ancien → risque prod reste ouvert ; nouveau digest scanné+dép metadata → résolution sur scope courant. |
| AC-12 | Réponse upstream paginée GitLab/GitHub → discovery complet dans scope ; webhook dupliqué → un job ; token sans droit → erreur claire et expurgée. |
| AC-13 | Bundle valide v2 importé offline → agents vérifient, rescan, finding nouveau ; aucun appel public. Bundle altéré, incompatible, expiré ou downgrade → rejet, ancien actif intact. |
| AC-14 | Politique : cas PASS, FAIL, UNKNOWN, exception expirée et scan partiel avec violation connue ; CLI exit codes 0/1/2/3 conformes. |
| AC-15 | Gitleaks détecte un secret canary → finding sans valeur dans logs/API/DB/artefacts ; pas de raw Gitleaks export par défaut. |
| AC-16 | Entrée hostile (archive traversal, lien, fichiers volumineux, DNS/redirect interdit, repo hook) → aucun accès hors workspace, aucun code client exécuté ni egress scanner. |
| AC-17 | Utilisateur viewer ne peut lancer scan/éditer policy ; approbateur ne peut auto-approuver exception prod ; audit contient action et outcome. |
| AC-18 | Kill Redis puis reprise → aucun job agent perdu ; reconstruction des effets outbox. Kill agent en upload → purge staging. |
| AC-19 | Compose fresh install avec versions lockées et sans password par défaut ; bootstrap/migrate puis UI opérationnelle ; backup + restore validés. |
| AC-20 | Annulation/archivage/revocation tenant ; jobs empêchés ; artifacts respectent rétention et contrôles d'accès. |
| AC-21 | Déclaration de runtime sans constat : UI et API indiquent declared/ci_attested ; pas de label observed inventé. |
| AC-22 | Charge pilote documentée, objectifs section 15 mesurés et limitations consignées. |

### 16.3. CI de notre produit

Stages :
1. lint (Pint, PHPStan, ESLint, vue-tsc, gofmt, go vet)
2. unit + contract + tests migrations
3. integration PostgreSQL/Redis, race Go
4. security (scan dépendances, secrets, SAST, licences, images)
5. build images multi-arch, SBOM et signature ; aucun push de PR non fiable avec credentials de release
6. e2e/airgap/recovery sur environnement isolé
7. release gated : artifacts versionnés, manifest digests, notes et runbooks

Tests non fiables sans accès secrets ni prod ; dépendances CI épinglées ; runner de release séparé. Code coverage indicatif ≥ 80 % du domaine critique (leases, politiques, RBAC, normalisation), mais AC prime sur chiffre global. Aucun test désactivé pour passer pipeline. Échec sécurité doit bloquer release ou exception documentée, limitée et approuvée.

## 17. Phases de développement (backlog exécutable)

Estimation indicative pour une personne expérimentée avec assistant de code : prototype vertical en quelques semaines, MVP pilote robuste en plusieurs sprints/mois. Aucun délai garanti ; le durcissement SaaS et l'air-gap demandent des preuves.

| Phase | Stories livrables | Dépendances | Definition of Done / Gate |
|---|---|---|---|
| 0 — Spikes/ADRs | Repo, versions.lock, compatibilité PHP/Go/Quasar, exécution Trivy/Syft/Gitleaks pinned, fixture OCI, signatures bundle, sandbox, licences | aucune | ADRs, tests offline + contrats initialisés, décisions P résolues ou explicitement bloquantes |
| 1 — Socle | Composer/Laravel, migrations org/RLS, auth, rôles, Quasar shell, Compose DB/Redis, bootstrap | 0 | AC-01,02,17 partiels ; API/UI login, vraie DB |
| 2 — Protocole agent | Jobs PostgreSQL, state machine, lease, enrollment, scopes, CLI fake handler local, audit, scheduler | 1 | AC-03 à 08,18 en test ; démonstration reprise après kill |
| 3 — Inventaire source | Connexion GitLab minimale + fetch, détection manifests, scanner adapters, normalisation, snapshots, artifacts | 2 | AC-09,10,15,16 pour source ; un scan réel fixture |
| 4 — Parc et images | GitHub App, discovery paginée, OCI digest/plateforme, CI imports, app/env associations | 3 | AC-09 image,11,12,21 ; pas de runtime faux |
| 5 — Offline | Mirror, trust store, bundle import/activation, cache agent, rescan, freshness | 3/4 | AC-13 + airgap réseau contrôlé |
| 6 — Gouvernance | Findings lifecycle, exceptions, policies, notifications, CLI gate, UI détail | 4/5 | AC-14,17,20 ; tests source/build/runtime |
| 7 — Pilote | Distribution compose, profils SaaS/hybride/on-prem, restore, telemetry, runbooks, load | 6 | AC-19,22, tous autres AC verts ; revue sécurité et licences |
| 8 — P1 | SSO, collecteurs Swarm/K8s, auth MFA, signature attestations, Renovate assisté | MVP validé | ADRs indépendants, droits écriture séparés, banc tests |

### 17.1. Première tranche verticale à assigner à Claude Code/Codex

Créer seulement phases 0–2, avec un type de mission **`diagnostic.ping` réservé au profil de développement** (retour de nonce, aucune commande). Démo :
1. Créer deux tenants et leurs pools/agents via seeders de test uniquement.
2. Agent A enroll et acquiert job A ; heartbeat, start et complete.
3. Créer job A2, tuer agent, simuler expiration, second agent reprend.
4. Démontrer refus du résultat de l'ancien agent et de B.
5. UI affiche agents, jobs et tentatives.
6. Remplacer la mission diagnostic par `repository.scan` sur dépôt fixture ; conserver les mêmes invariants de protocole.

Definition of Done de chaque story : code, types/contrats, migrations, tests sécurité, doc, logs expurgés, commandes reproductibles et liste des limitations. Aucun fake handler dans image prod. Aucun usage de credentials réels sans accord et autorisation.

## 18. Évolutions prévues sans réarchitecture

### 18.1. Remédiation

Ajouter tables `remediations`, `approvals`, `test_runs`, `external_actions`. Renovate prépare PR/MR via connexion écriture distincte et consentement explicite ; pas de token lecture réutilisé. Un executor sandbox certifié **pour exécution de code** (niveau de risque supérieur au scan) compile/teste en environnement éphémère, sans production, sans secrets de déploiement. Valider avant toute automatisation. Mise à jour majeure, migration DB et déploiement restent validation humaine initiale. Vérification post-déploiement du digest et réévaluation. IA facultative, avec guards ; le code du client et les rapports sont des données non fiables, jamais des instructions.

### 18.2. Gateway

Connecteurs vers Traefik/Kong/NGINX/F5 existants avec permissions lecture puis admin isolées et règles versionnées. WAF managé pour clients sans gateway seulement après étude SLO, HA, TLS, coûts de trafic, bypass origine et responsabilité. Le plan de trafic est indépendant du plan d'analyse : panne AppGuardian ne doit pas couper le service client dans MVP. Aucun accès HTTP externe ne suffit à évaluer une application interne ou à garantir la sécurité des autorisations métier.

### 18.3. Tests fonctionnels / socles

Playwright en environnement isolé, parcours validés, comptes de test, données non production ; capture volontaire, gestion consentement. Inventaire de technologie et compatibilité runtime maintenu via sources éditeurs. Pas de migration automatique sans oracle de validation fonctionnelle.

## 19. Invariants non négociables (AGENTS.md)

- Respecter les contrats versionnés ; pas de modification silencieuse incompatible.
- Toute donnée client porte tenant ; tester RLS et autorisations sur PostgreSQL réel.
- Le serveur orchestre, l'agent applique des types connus ; jamais de shell distant.
- PostgreSQL est source de vérité ; Redis ne détient pas le bail agent.
- Chaque tentative est protégée par identité/lease/génération ; artefacts et effets sont idempotents.
- Aucune exécution de dépôt ou image cliente dans le MVP ; pas de socket Docker privilégié.
- Les scanners sont isolés, sans réseau ni secrets ; refus si environnement de sécurité insuffisant.
- Offline réel, sans IA et sans service cloud obligatoire.
- Une base périmée, une erreur ou une absence de preuve ne deviennent jamais un PASS.
- Source, build, runtime et preuves déclarées/observées restent séparés.
- Secrets et raw evidence sensibles jamais divulgués ; principe du moindre privilège.
- Ne pas mettre en production sans AC sécurité, restauration, licences et spike isolation réussis.
- Aucune fonctionnalité write/deploy/gateway avant phase dédiée et approbation.

## 20. Risques, garde-fous et arbitrages ouverts

| Risque / hypothèse | Impact | Réponse |
|---|---|---|
| Outils tiers incompatibles avec air-gap complet | Bloquant MVP on-prem | Spike avec versions réelles, couverture claire, adaptateurs remplaçables |
| Licences redistribution (scanners, DB, règles, images) | Bloquant commercial | Inventaire licence/SPDX, revue juridique et mode BYO si nécessaire |
| Analyse statique vulnérable à contenu hostile | Bloquant SaaS | Sandbox indépendante, quotas, pentest plateforme, pas de startup public avant validation |
| Détection de versions imprécise | Faux sentiment sécurité | Confidence, evidence, unknown, tests fixtures |
| SBOM incomplète / format non supporté | CVE manquées | Couverture, rescan cible, aucune résolution automatique hors couverture |
| GitLab/OCI/API hétérogènes | Coût intégration | Versions pilotes et adaptateurs ; import CLI universel fallback |
| RLS contexte mal configuré | Fuite inter-tenant | Rôle réel, transaction-local, tests pooling et audits |
| Volume SBOM important | Coût DB/stockage | Dédoublonnage par contenu, rétention, pagination et tests |
| Maintenance automatique trop ambitieuse | Régressions | Hors MVP, PR seulement puis test/approbation |
| On-prem déconnecté durablement | Veille obsolète | Freshness explicite ; politique inconnue/bloquée |
| Marché déjà concurrentiel | Rentabilité incertaine | Pilotes, mesure temps gagné et willingness-to-pay |

Décisions avant mise en production : choix exact des versions et licences, executor sandbox, provider de secrets, stockage fichiers vs S3, SSO/MFA obligatoire client, stratégie de mise à jour offline et responsabilités contractuelles, taille charge réelle. Le choix de maintenir localement Trivy au lieu d'imposer Dependency-Track est intentionnel pour limiter les dépendances P0.

## 21. Recette pilote recommandée

Utiliser des dépôts de démonstration ou propres à l'équipe et expressément autorisés. Constituer un parc pilote fictif représentatif :
- Vue/Laravel avec Composer/npm et Docker ;
- frontend Vite + backend Node ;
- application avec 3 images (api/web/worker) ;
- image déployée plus ancienne que la branche ;
- faux secret canary sans valeur réelle ;
- cas catalogue obsolète et scan incomplet.

Exécuter mode SaaS simulé (GitHub public/fixture), hybride (GitLab/OCI internes), air-gap sur réseau test. Mesurer : temps onboarding, taux de couverture, différences source/production détectées, latence signalement après import, nombre de faux positifs, coût d'exécution par app, effort de correction et de maintenance. Valider l'intérêt auprès de 3 à 5 équipes, sans prétendre que le produit remplace un RSSI.

**Critère produit :** un responsable peut prouver quelles versions sont déployées (ou déclarer l'absence de preuve), identifier les risques et socles obsolètes, et obtenir un verdict de release étayé, y compris sans accès Internet.

## 22. Références techniques et vérifications à reprendre

Sources officielles consultées pour les mécanismes PostgreSQL, les connecteurs et capacités des outils ; les versions exactes, flags, comportements et licences doivent être retestés sur la release pinned.

- PostgreSQL, Row Security Policies : https://www.postgresql.org/docs/18/ddl-rowsecurity.html
- PostgreSQL, SELECT / SKIP LOCKED : https://www.postgresql.org/docs/current/sql-select.html
- GitHub Apps, installation et permissions : https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation
- GitHub Apps, bonnes pratiques : https://docs.github.com/en/apps/creating-github-apps/about-creating-github-apps/best-practices-for-creating-a-github-app
- GitLab, scopes tokens : https://docs.gitlab.com/security/tokens/access_token_scopes/
- Trivy, gestion des DB et options de mise à jour : https://trivy.dev/docs/latest/guide/configuration/db/
- Syft, génération et formats SBOM : https://oss.anchore.com/docs/guides/sbom/getting-started/
- Syft, repository officiel : https://github.com/anchore/syft

Autres références à valider pendant phase 0 (liens de documentation de projet, pas preuve de compatibilité) :
- https://laravel.com/docs/ ; https://quasar.dev/
- https://github.com/gitleaks/gitleaks ; https://cyclonedx.org/ ; https://github.com/package-url/purl-spec
- https://endoflife.date/ ; https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- https://openapis.org/ ; https://json-schema.org/ ; https://www.rfc-editor.org/rfc/rfc9457
- https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html

---

**Fin du dossier.** Les squelettes de code, commandes CLI, API et compose sont des contrats de conception. Aucun logiciel AppGuardian n'est livré ni prétendu testé par ce document.
