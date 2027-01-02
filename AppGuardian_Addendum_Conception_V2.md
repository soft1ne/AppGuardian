# AppGuardian — Addendum de conception V2
## Maintenance continue et gouvernance des applications développées avec l'IA

**Date :** 1er janvier 2027 — **Statut :** proposition de conception à valider avant implémentation.
**Document de référence :** AppGuardian_Dossier_Conception_Technique.md (V1).
**Destinataires :** Claude Code, Codex, développeurs et responsables de sécurité.

## 0. Mode d'emploi et statut des décisions

Cet addendum complète la V1. Il ne remplace ni les contrats existants, ni les ADR approuvées, ni les exigences de sécurité. En cas de conflit, ouvrir une ADR et modifier explicitement les contrats et les tests. Ne pas réécrire le socle déjà livré.

- **V — Validé par le porteur du projet :** la finalité est la prise en charge durable des applications, notamment celles produites par un assistant IA, et l'amélioration de leur sécurité et maintenabilité au-delà de la création initiale ; conserver une offre adaptée aux entreprises isolées.
- **E — Existant déclaré :** phases 0–2 livrées et durcies, première tranche de phase 3 agent GitLab/gVisor livrée selon les comptes rendus de Claude. À vérifier dans le dépôt avant de coder. La seconde tranche serveur n'est pas déclarée livrée.
- **P — Proposition :** tout nouveau choix technique de cet addendum, y compris les niveaux d'autonomie, connecteurs, priorités et métriques, reste à valider.
- **H — Hypothèse :** le client a un dépôt accessible, un propriétaire, des droits autorisés et un moyen reproductible de construire/tester l'application. Les applications sans ces prérequis sont suivies en lecture seule ou en mode conseil.

### Modifications à appliquer à la V1

| Domaine V1 | Modification V2 |
|---|---|
| Objectifs / MVP | Conservation du MVP inventaire ; ajout d'un MVP commercial de maintenance M1–M3 |
| Architecture / agents / leases / sécurité | Conservation ; nouveaux exécuteurs isolés, classes de capacités et actions externes réconciliables |
| Données / API / scanners | Extensions additives, import des preuves existantes, état réel déployé, remédiations, tests et décisions |
| Offline / connecteurs | Maintenance déterministe sans IA ni Internet ; transfert contrôlé de paquets ; connecteurs CI, Git, déploiement |
| UI / alertes | Vue application orientée actions et preuve de correction ; campagnes multi-applications |
| Tests / phases / critères | Les AC V1 restent applicables ; ajout AC-Mxx ; phases M distinctes sans renumérotation |
| Gateway | Option future de protection runtime, jamais un prérequis ni une garantie de sécurité |

**Règle immédiate :** terminer la tranche 3.2 conformément aux contrats V1, sauf incompatibilité documentée avec cette V2. Ne pas faire évoluer le lanceur root en shell générique. Ne pas créer un orchestrateur IA avant la validation des preuves et de la chaîne de test.

## 1. Vision produit

> Vous créez votre application avec Claude, Codex ou un autre outil. AppGuardian en assure le suivi technique et de sécurité après sa livraison, détecte les changements nécessaires, prépare des corrections, les vérifie indépendamment et accompagne leur mise en production selon votre politique.

Le problème n'est pas seulement le nombre de vulnérabilités présentes aujourd'hui. C'est l'absence de responsable compétent et disponible demain, quand une CVE sort, qu'un runtime arrive en fin de support, qu'une dépendance n'est plus maintenue ou qu'une mise à jour casse une fonctionnalité métier.

### Deux parcours, une seule plateforme

**Créateur indépendant / vibe coding :** connecter un dépôt et, si possible, la plateforme de déploiement ; découvrir la stack ; produire un premier bilan ; configurer une recette minimale ; recevoir des propositions actionnables, vérifier ou approuver visuellement ; suivre leur déploiement.

**Entreprise :** reprendre l'inventaire existant et ses preuves CI (Sonar, Checkmarx, Gitleaks, SBOM, scanners, registres). Corréler un rapport au commit, à l'artefact et à l'environnement. Identifier les actions réellement nécessaires, affecter un propriétaire, ouvrir des MR, orchestrer la recette et les fenêtres de changement. Installation centralisée ou par zone réseau, pas un agent obligatoire à côté de chaque application.

### Ce que l'on vend

- Surveillance continue, même sans nouveau commit.
- Connaissance du socle et des versions réellement utilisées.
- Maintenabilité : mises à jour régulières, fins de support, dette en attente, migrations planifiées.
- Correction contrôlée, preuves de non-régression, suivi de mise en service.
- Continuité de responsabilité : historique, propriétaire, échéance, exception expirante, escalade.

Ce n'est pas une promesse de sécurité absolue, d'absence de bug, d'exploitation 24/7 ni de compatibilité universelle. Les scanners sont des fournisseurs de preuves, pas la finalité. Les tests générés ne prouvent pas à eux seuls le comportement attendu.

### Périmètres de livraison (P)

| État | Promesse démontrable | Limites |
|---|---|---|
| P0 / V1 | Inventorier et surveiller | Pas de correction automatique |
| P1 / MVP commercial M1–M3 | Proposer une correction concrète et une recette comparative, ouvrir une PR/MR sur autorisation | Déploiement manuel/externe, pas de fusion autonome |
| P2 / M4–M6 | Automatiser les changements éligibles, suivre les déploiements, gouverner un parc | Autonomie limitée par politique, preuves, droits, capacité de restauration |
| P3 / ultérieur | Protection runtime via gateway, diagnostics approfondis, migrations majeures assistées | Produit séparément qualifié |

Hors MVP commercial : WAF développé maison, hébergement généraliste, prise de contrôle de serveur production, remplacement de Sonar/Checkmarx, exécution de commandes IA arbitraires, migration majeure autonome, auto-approbation par une IA, support universel de toutes les stacks.

## 2. Parcours utilisateur cible

### 2.1 Application créée avec Claude

1. Créer un compte et une application AppGuardian. Installer une intégration Git en lecture sur les dépôts choisis. Alternative : agent on-prem et connecteur local.
2. Découvrir manifests, locks, images, CI, versions et services ; indiquer les inconnues. Associer l'environnement production à un digest ou commit attesté, jamais au seul HEAD.
3. Identifier les risques de sécurité et d'obsolescence ; afficher en langage clair impact, urgence, solution, incertitude et mode de vérification.
4. Définir les parcours essentiels : connexion, recherche, création de données de test, modification, export, droits. L'utilisateur valide la recette. Proposer un enregistrement assisté ou importer les tests existants.
5. AppGuardian détecte une nouvelle vulnérabilité ou une version hors support. Il calcule un plan de correction, crée un changement sur une branche dédiée, lance les vérifications sur un environnement jetable.
6. L'utilisateur reçoit une synthèse avant/après, les résultats des parcours, le diff, les risques et les conditions de mise en production. Une PR/MR peut être ouverte si autorisée.
7. AppGuardian suit le résultat de la CI et le déploiement externe ; confirme la version corrigée effectivement en production, ou conserve le problème ouvert.

Une fusion Git peut déclencher une mise en production automatique (ex. plateforme de preview/hosting). Le connecteur doit déclarer cet effet et considérer la fusion comme une autorisation de déploiement si applicable. Pas de fusion si cet effet est inconnu.

### 2.2 Parc entreprise

Exemple : 20 applications Laravel/Vue, GitLab interne, Artifactory, pipeline Sonar/Gitleaks/scan SBOM, plateforme de déploiement interne, OIDC. AppGuardian importe les données de pipeline existantes, identifie les applications partageant un socle obsolète, prépare des MR distinctes et suit leur recette puis livraison dans les workflows existants. Il ne contourne ni la protection des branches ni le processus de release.

Modes d'onboarding : Git provider, import SBOM (artefact identifié), inventaire manuel, liste de dépôts autorisés, import d'un catalogue interne. Découverte automatique limitée aux ressources explicitement autorisées.

### 2.3 Matrice des capacités (P)

Chaque application a des capacités observées et un statut configured / verified / unavailable / expired.

| Capacité vérifiée | Effet permis |
|---|---|
| read_source | analyse source et manifests |
| read_artifact | analyse image/SBOM réel |
| write_branch | préparation sur branche dédiée |
| open_change_request | PR/MR sans fusion |
| build_preview | construction isolée |
| execute_recipe | tests indépendants |
| observe_deployment | confirmation environnement |
| approve_merge / deploy | uniquement actions expressément autorisées, après gates |
| rollback | seulement procédure vérifiée et compatible données |

Sans dépôt, conseil et inventaire. Sans preview, pas d'autonomie de changement. Sans observation du déploiement, statut « fusionné, déploiement non vérifié ». Un connecteur manquant ne doit jamais être simulé en succès.

## 3. Architecture additive

```mermaid
flowchart TD
  UI[Quasar / API / MCP] --> CP[Laravel control plane]
  CP --> DB[(PostgreSQL RLS)]
  CP --> Q[Valkey / Horizon]
  CP --> PL[Planificateur et politiques]
  PL --> J[Jobs et leases V1]
  J --> A[Agent Go par zone]
  A --> S[Lanceur scanners gVisor existant]
  A --> B[Exécuteur build/test séparé]
  B --> T[Preview isolée + runner Playwright]
  A --> C[Connecteurs locaux Git/CI/registre]
  CP --> E[Effect dispatcher et réconciliation]
  E --> C2[Connecteurs SaaS autorisés]
  C --> G[SI interne]
  C2 --> G2[Services Git/CI/hosting]
  G --> CP
  G2 --> CP
```

Le planificateur et les décisions sont serveur ; les tâches sont typées, versionnées, bornées, et attribuées à un pool éligible. PostgreSQL reste la source de vérité ; Valkey facilite le travail asynchrone, ne constitue pas un verrou de sécurité exclusif. Reprendre le protocole de lease, générations, tokens, annulations, artefacts et outbox existants.

**Séparation impérative :** scanner sans réseau ni secrets ; récupération Git/registre via connecteur contrôlé ; build/test exécutant du code non fiable dans un environnement distinct (VM éphémère ou sandbox qualifiée incluant isolation de réseau, ressources et secrets). Ne pas monter socket Docker de l'hôte dans le code client ; ne pas partager le rootfs ni le launcher scanners avec les builds. Les dépendances passent par miroirs/relais autorisés ; la preview ne joint ni la production ni le réseau interne par défaut. Les identifiants Git en écriture et déploiement restent hors de l'exécuteur. Un passage réussi de gVisor pour les scanners ne valide pas l'isolation des builds.

**Modes :** SaaS control plane + runners managés ou privés ; hybride control plane SaaS + agents sortants mTLS vers endpoints autorisés ; on-prem control plane et agents dans le SI ; air-gap avec import/export signé. Une zone peut héberger un pool pour plusieurs applications selon la séparation tenant et la confiance. Le client sans accès Internet n'a pas besoin d'exposer son application.

### Nouveaux job types (P, noms à aligner sur V1)

- inventory.refresh, advisory.reconcile : collecte et correspondance, lecture seule.
- remediation.plan, remediation.patch : plan, diff, aucune commande libre.
- preview.build, preview.launch, verification.run : profil de build préapprouvé, tests et evidence.
- change.publish, deployment.observe : effets externes séparés, droits minimaux.
- health.probe : endpoints préconfigurés, GET/HEAD non destructifs.

Chaque contrat doit définir inputs/outputs stricts, types, limites, erreurs permanentes/transitoires, idempotence, génération, timeouts, artefacts, policy snapshot. Pas d'URL arbitraire issue d'un job, ni de shell fourni par control plane ou modèle. Les profils de build peuvent exécuter des scripts versionnés du dépôt exclusivement dans l'environnement non fiable isolé ; décision de capacité locale obligatoire. Validation locale des repositories, hosts, profils et actions.

## 4. Jumeau technique et preuves

Conserver la relation application → dépôts → composants → releases/artefacts → environnements. Un composant est identifié notamment par son purl, ecosystem, version, portée et preuve ; une image par digest immuable et plateforme. Différencier source, lockfile, artefact et runtime.

Enregistrer provenance de chaque résultat : scanner/connecteur, version, DB advisory, horodatage, commit/digest, statut, couverture et date d'expiration. Rapports externes non attestés = déclarations provenance faible, pas validation universelle. Sources contradictoires signalées ; absence de finding ≠ preuve d'absence.

Moteur de rapprochement : CVE/GHSA/OSV alias quand justifié, advisory spécifique écosystème, plage de versions évaluée avec règles propres à l'écosystème, exceptions/VEX avec portée, justification, autorité et expiration. Les données EOL sont versionnées avec source, date et confiance. Ne pas inventer une date de fin de support.

Recalcul incrémental lors du changement de catalogue CVE/EOL ou preuve de déploiement, même si le commit ne change pas. Ne jamais fermer un problème production sur la seule présence d'une MR corrigée. États distincts affected_source, fix_prepared, fix_merged, fix_deployed_verified, exception_active, unknown. Les rapports périmés dégradent la couverture.

## 5. Modèle de données (P)

Les noms ci-dessous sont logiques ; réutiliser tables V1 lorsqu'elles couvrent le besoin. Toutes les tables métier portent organization_id, clés/contraintes tenant-aware, RLS FORCE selon les ADR existantes, timestamps UTC, UUID/identifiants conformes V1. Relations FK composites (organization_id, id), aucune référence inter-tenant. Réutiliser artefacts, événements, audit log, jobs, agents et connecteurs existants.

| Entité | Champs essentiels supplémentaires |
|---|---|
| application_profiles | application_id, owner_id, criticality, stack_json, support_status, inventory_updated_at |
| environments | application_id, name, class, provider_connection_id, external_ref, observed_at, observation_status |
| releases | application_id, repository_id, commit_sha, artifact_digest, platform, provenance_ref |
| deployments | environment_id, release_id, external_id, observed_status, observed_at, evidence_id |
| capabilities | application_id, environment_id nullable, type, status, verified_at, expires_at, constraint_json |
| evidence_records | application_id, subject_kind/id, source_kind/version, commit_sha, artifact_digest, collected_at, expires_at, coverage_json, artifact_id, trust_level |
| maintenance_policies | scope, version, schema_version, policy_json, state, created_by, activated_at |
| maintenance_candidates | application_id, component_ref, advisory_id nullable, reason, target_version, current_version, risk_class, evidence_id, dedup_key, state |
| remediations | candidate_id, policy_version_id, base_commit_sha, state, lock_version, current_revision_id, deadline_at |
| remediation_revisions | remediation_id, number, plan_json, diff_digest, candidate_commit_sha, changed_paths_json, tool/model provenance, created_at |
| test_suites | application_id, immutable_version, status, owner_id, manifest_digest, critical_paths_json |
| test_journeys | suite_id, key, critical, declared_assertions, fixture_ref, ordered_steps_json |
| fixture_versions | application_id, version, digest, sanitized, artifact_ref |
| preview_runs | revision_id, variant baseline/candidate, image_digest, fixture_version_id, isolated_env_ref, expires_at, state |
| verification_runs | revision_id, suite_id, baseline_run_id, candidate_run_id, status, coverage_json, result_digest |
| verification_cases | run_id, journey_key, variant, attempt, outcome, duration_ms, evidence_id |
| approvals | remediation_id, revision_id, approval_kind, context_digest, actor_id, decision, expires_at, revoked_at |
| external_actions | remediation_id, type, idempotency_key, input_digest, status, external_ref, lease_generation, attempts, last_error |
| maintenance_campaigns | policy_id, template_json, limits_json, state, owner_id |
| campaign_items | campaign_id, application_id, remediation_id, stage, status |
| health_checks | environment_id, kind, target_ref, expected_json, interval, enabled |
| health_observations | health_check_id, deployment_id, outcome, observed_at, metrics_json |
| maintenance_incidents | application_id, deployment_id, severity, state, reason, evidence_id |

Unicité candidate (tenant, application, dedup_key) avec hash canonique sujet/version/advisory/scope ; une remediation active par sujet selon politique ; une action externe unique par idempotency_key. Indices tenant+état+date, tenant+application+date, tenant+digest. Lock optimiste pour transitions ; transaction + outbox ; opérations longues hors transaction. Rétention preuves sensibles configurable ; pas de secret dans JSON, logs ou artefacts ; supprimer ou masquer captures et traces selon politique.

## 6. Détection, priorisation et remédiation

Types : vulnérabilité, fin de support, version en retard, dépendance abandonnée (preuve nécessaire), image de base obsolète, dérive environnement, défaut de configuration, test manquant. Prioriser par impact de l'app, exposition connue, exploitabilité attestée, sévérité, présence runtime, disponibilité d'une correction et échéances. Afficher les facteurs ; inconnues ne valent pas zéro.

**Risque de changement :** R0 conseil/lecture ; R1 patch borné compatible politique (pas automatiquement sûr) ; R2 minor/lock complexe ou changement de comportement possible ; R3 migration majeure, auth, données, permissions, infrastructure, pipelines, système de sécurité. R3 manuel/assisté uniquement. Une modification inattendue de fichier sensible reclassifie vers R3.

**Niveaux d'autonomie :** L0 observer ; L1 plan ; L2 branche + PR/MR après autorisation ; L3 publication automatique en PR/MR pour changements éligibles avec gates configurés ; L4 fusion/déploiement bornés, opt-in explicite, hors MVP. L4 n'autorise jamais modifications destructrices ou levée de règles. Configuration restrictive par défaut.

Exemple de politique (schéma à formaliser) :
```json
{
  "schema_version": 1,
  "autonomy": "L2",
  "allowed_ecosystems": ["composer", "npm"],
  "allowed_changes": ["patch"],
  "protected_paths": [".gitlab-ci.yml", ".github/**", "database/migrations/**", "auth/**"],
  "max_changed_files": 12,
  "max_active_remediations_per_app": 1,
  "require_baseline_pass": true,
  "require_all_critical_journeys": true,
  "allow_ai": false,
  "allow_merge": false,
  "allow_deployment": false
}
```

Plan déterministe en premier : intégration Renovate ou adaptateur package manager dans sandbox, version cible non vulnérable étayée, lock recalculé, diff et scans. Choix du moteur à décider par spike ; ne pas réimplémenter un résolveur de dépendances. Une IA optionnelle peut expliquer ou proposer un diff limité si mode déterministe insuffisant. Elle ne reçoit pas secrets, droits Git/CI ni outil d'exécution arbitraire ; sources, résultats et instructions du dépôt sont données non fiables. Contrôler diff, symlinks, permissions, fichiers générés, sous-modules, dépendances nouvelles, limites et scope avant toute publication. Refuser modification des protections/tests de référence via la même remédiation. À défaut de correction admissible : état blocked avec motif.

## 7. Cycle durable et effets externes

```mermaid
stateDiagram-v2
  [*] --> detected
  detected --> planned
  planned --> patching
  patching --> verifying
  verifying --> awaiting_approval
  awaiting_approval --> publishing
  publishing --> published
  published --> merged
  merged --> deployment_pending
  deployment_pending --> deployed_verified
  verifying --> blocked
  patching --> blocked
  awaiting_approval --> stale
  publishing --> reconciling
  reconciling --> published
  reconciling --> blocked
  deployment_pending --> incident
```

États terminal/reprise/cancel explicites. Une révision est immutable, un changement de HEAD/base, plan/diff, profil de tests, policy ou prérequis critiques rend l'approbation obsolète ; revalider. Une approbation référence le digest canonique du tenant/app/revision/base/candidat/diff/policy/verification/effet/cible/expiration. Le serveur recontrôle permissions, données et préconditions au moment de l'effet. Annulation ne signifie pas que l'effet externe déjà émis est annulé.

External actions : outbox transactionnelle puis réservation et dispatch ; fence de génération pour le résultat ; idempotence chez le fournisseur ou clé de corrélation telle que branche dédiée. En cas de timeout après émission, réconcilier en lecture avant de réessayer. Ne jamais promettre exactly-once sur API externe. Si ambiguïté persistante, bloquer et demander intervention. Les connecteurs ne fusionnent jamais une branche dont le commit attendu diffère ; utiliser précondition provider et protections natives, sinon interdire cette autonomie.

## 8. Recette fonctionnelle indépendante : cœur de la différenciation

### 8.1 Établir le comportement attendu

Trois sources complémentaires : tests existants du projet, enregistrement de parcours utilisateur (Playwright), tests proposés par IA mais validés par le propriétaire. L'outil peut suggérer des scénarios à partir de routes et du code ; il ne possède pas la vérité métier. Une suite de référence est versionnée, approuvée et stockée indépendamment du diff de remédiation. Les tests modifiés dans une MR ne remplacent jamais silencieusement le référentiel utilisé pour l'évaluer.

Un parcours comporte préconditions, rôle, données synthétiques, actions explicites, assertions fonctionnelles et nettoyage. Ne pas traiter screenshot, HTTP 200 ou absence d'exception comme preuve suffisante. Prévoir contrôles négatifs (accès refusé, rôle insuffisant, données d'un autre tenant, validation serveur), et assertions persistantes via API ou réouverture de la page. Pour un produit très simple : connexion, un parcours métier CRUD, un test permissions constituent un point de départ proposé, non une couverture universelle.

### 8.2 Format de recette (P)

```yaml
schema_version: 1
suite: facturation-v1
journeys:
  - key: creer_facture
    critical: true
    role: gestionnaire
    fixture: synth-facturation-v1
    steps:
      - action: goto
        path: /factures
      - action: click
        selector: { test_id: nouvelle-facture }
      - action: fill
        selector: { label: Montant }
        value: "30.00"
      - action: click
        selector: { role: button, name: Enregistrer }
      - action: expect_visible
        selector: { text: Facture créée }
      - action: reload
      - action: expect_visible
        selector: { text: "30.00" }
```

Compiler une liste blanche d'actions vers Playwright : navigation relative à la preview autorisée, click, fill, select, wait borné, expect visible/text/URL, assertions de données et statut HTTP via adaptateurs typés. Pas d'eval, script JS libre, URL externe ou sélecteur interprété comme commande. Les tests existants programmatiques sont eux-mêmes du code non fiable à isoler. Les assertions d'un exemple ne suffisent pas forcément à un vrai cas (isoler les fixtures, identifier précisément la ligne créée).

Processus : proposer parcours → enregistrer/éditer → exécuter sur baseline → revue propriétaire → activer une version immuable. Le state Playwright contenant cookies/tokens est secret éphémère, non committé ni archivé dans les preuves. Comptes test et rôles exclusivement dédiés, secrets temporaires, captures expurgées. Le MVP peut importer le code Playwright existant avant de fournir un recorder graphique complet.

### 8.3 Comparaison baseline / candidat

1. Attester le commit de référence, image de base et profil build. Construire depuis les locks, avec miroirs autorisés.
2. Créer deux previews isolées indépendantes : baseline (commit avant patch) et candidat (commit du patch), chacune avec la même version de configuration et fixtures synthétiques, sauf différence déclarée liée à la correction. Isoler DB, queues, stockage et clés.
3. Vérifier démarrage, migrations sur données jetables, tests unitaires/intégration, scans et règles sécurité ; exécuter la même suite de référence et mêmes assertions sur les deux.
4. Capturer preuves et métriques bornées : statut par cas, traces filtrées, artefacts, durées et versions. Comparer uniquement si conditions compatibles. Pour EOL/CVE, vérifier la version cible effective dans l'artefact candidat et la résolution du finding à périmètre comparable.
5. Nettoyer les deux environnements ; supprimer secrets, volume et identités temporaires ; TTL et reaper en cas d'interruption.

**Ne jamais tester en écriture contre la production.** Pas de copie brute de données réelles : fixtures générées ou jeu anonymisé explicitement approuvé, stockage séparé. Pour Supabase/BaaS, projet/tenant de test distinct, jamais service_role de production ; tester RLS avec sessions de rôles réels de test. Paiement/mail/webhooks : doubles de test ou sandbox prestataire, aucun effet réel.

### 8.4 Verdict machine

| Situation | Verdict et action |
|---|---|
| Baseline et candidat passent, vulnérabilité ciblée absente avec preuves fraîches, gates OK | eligible_for_review |
| Baseline passe, candidat échoue | regression, publication bloquée par défaut |
| Baseline échoue | baseline_broken, revue manuelle, pas d'autonomie |
| Suite absente, périmètre incomplet ou runner indisponible | insufficient_evidence, jamais « vérifié » |
| Flaky / timeout / préviews non comparables | inconclusive, retries bornés et tracés |
| Finding persistant, nouvelle critique, version réelle inconnue | security_gate_failed |
| Code des tests ou assertions affaiblis par le patch | policy_violation |

La couverture fonctionnelle est une liste de parcours déclarés et vérifiés, pas un score global de fiabilité. Un ratio de tests passants ne remplace pas un test critique échoué. Les checks de CI existants sont importés avec leur provenance, sans masquer les checks AppGuardian. Les exceptions requièrent un acteur habilité et une durée ; aucune exception ne peut autoriser des effets interdits par les règles de sécurité. IA ne décide jamais de son propre succès. Test de validation : insérer délibérément une régression dans un projet fixture et montrer qu'elle bloque le patch.

## 9. Contrats API additionnels

Préfixe logique /api/v1 à aligner sur V1. OpenAPI 3.1 + JSON Schema versionnés, tests de contrats Laravel/Go/Vue. Les routes sont indicatives jusqu'à ADR ; réutiliser authentification, pagination, erreurs et conventions existantes. Scopes ci-dessous conceptuels, tenant déduit de l'identité authentifiée et non d'un ID fourni sans contrôle.

| Méthode et route | Autorisation métier | Résultat |
|---|---|---|
| GET /applications/{id}/maintenance | read | état socle, couverture, actions et preuves |
| GET /applications/{id}/deployments | read | versions observées / inconnu |
| GET /applications/{id}/candidates | read | candidats filtrés et paginés |
| POST /applications/{id}/refresh | operator | 202 operation_id |
| POST /candidates/{id}/remediations | maintainer | 202 remediation_id |
| GET /remediations/{id} | read | état, révisions et liens preuves |
| POST /remediations/{id}/verify | maintainer | 202 verification_run_id |
| POST /remediations/{id}/approve | approver | décision liée à context_digest |
| POST /remediations/{id}/publish | maintainer | 202 external_action_id, après gate |
| POST /remediations/{id}/cancel | maintainer | 202 état demandé, réconciliation |
| POST /applications/{id}/test-suites | test_owner | brouillon de suite |
| POST /test-suites/{id}/activate | test_owner | version immuable approuvée |
| POST /applications/{id}/evidence/import | connector | 202 import_id |
| GET /operations/{id} | read | résultat asynchrone |
| POST /campaigns | portfolio_manager | brouillon de campagne |
| POST /campaigns/{id}/start | portfolio_manager | 202 programme par lots |

Tous POST à effets acceptent Idempotency-Key lié à identité/tenant/route et hash de demande ; même clé + corps différent → 409 ; pas de doublon après relivraison. Toute approbation et publication contrôle expected_revision et context_digest. Limiter taille, débit, pagination, stockage et CPU tenant/pool. Erreurs 403 (action non autorisée), 404 (objet invisible selon politique V1), 409 (conflit de révision/capacité/état), 422 (format/policy), 429 (quota). Un 202 ne signifie pas que l'action est exécutée.

Exemple de demande et réponse :
```json
{
  "expected_revision": 2,
  "context_digest": "sha256:<digest>",
  "decision": "approve",
  "approval_kind": "publish_change",
  "comment": "Recette métier validée"
}
```
```json
{
  "id": "<remediation-id>",
  "state": "awaiting_approval",
  "revision": 2,
  "risk": "R1",
  "verification": {
    "verdict": "eligible_for_review",
    "baseline": "passed",
    "candidate": "passed",
    "critical_journeys": {"total": 3, "passed": 3},
    "proof_ref": "<evidence-id>"
  },
  "production_status": "still_affected",
  "allowed_actions": ["approve"]
}
```

Import : envelope avec schema_version, source, source_version, external_run_id, repository_ref, commit_sha/artifact_digest, collected_at, coverage et artifact_ref/hash. Adapter les formats natifs (CycloneDX/SPDX, SARIF, rapports fournisseurs). Conserver le rapport brut sous limites et accès contrôlé, transformer en preuves normalisées. Les webhooks vérifient signature/secrets, fenêtre de rejeu si support, delivery id, tenant, repository et événements autorisés ; lecture provider de confirmation avant action sensible.

## 10. Connecteurs et modes d'intégration

| Connecteur | Priorité proposée | Rôle |
|---|---|---|
| GitLab (interne ou SaaS) | M1/M2 | dépôts, pipelines, MR, approvals, commit |
| GitHub App | M1/M2 | installation par dépôts autorisés, checks, PR |
| SBOM CycloneDX/SPDX, SARIF | M1 | ingestion par CI indépendante du fournisseur |
| Sonar / Checkmarx | après M1 | résultats et gates via adaptateurs selon éditions/licences |
| Artifactory / OCI registry | poursuivre V1 | digest, inventaire image, attestations |
| Docker Compose preview | M3 spike | profil supporté, dans runner isolé |
| Hébergeur (un seul initialement) | M3/M4 spike | état de preview/déploiement et commit/digest |
| Déploiement d'entreprise | M4 | webhook/adapter CI/CD ; ODE via adaptateur spécifique si autorisé |
| SMTP / Teams / webhook | V1/M1 | alertes actionnables sans secrets |
| OIDC | poursuivre V1 | identité et gouvernance |
| MCP | M5 | interaction avec assistant de développement |

Chaque connecteur implémente discover/capabilities/health/read/normalize, puis prepare/execute/reconcile pour actions autorisées. Tous les connecteurs n'implémentent pas les écritures. Réponse typée unsupported et affichage clair. Credentials en coffre, séparation lecture/écriture et tokens courts si possible ; rotation/révocation ; pinning des hosts et CA locales, absence de SSRF ou redirections hors liste. Aucune présomption de droits/licence de réutilisation des données fournisseurs. Tester une instance réelle explicitement autorisée avant de déclarer un connecteur supporté.

### Interopérabilité CI

Adapter générique : un job de CI envoie SBOM/rapport signé ou authentifié (commit, pipeline, digest), le serveur normalise et n'exécute rien sur l'hôte. En retour, un check de maintenance peut publier un verdict et lien preuves sur la PR selon les permissions. Pas de modification automatique de pipelines protégés. Les builds et tests peuvent être délégués à une CI de confiance à condition d'obtenir une attestation suffisante, de vérifier identité des artefacts et de respecter les frontières de l'environnement test. Un runner fourni par le dépôt n'est pas automatiquement de confiance.

## 11. Intégration dans le workflow IA (M5, P)

AppGuardian reste utilisable sans modèle, sans Claude et sans Internet. Exposer d'abord API REST et CLI authentifiée, puis serveur MCP en façade de l'API. Un plugin spécifique IDE est optionnel.

Outils MCP typés (pas de shell ni de token principal exposé) :
- list_applications, get_application_health, list_maintenance_candidates ;
- get_remediation_plan, get_verification_summary ;
- request_analysis, propose_remediation (asynchrones, scopes explicites, quotas) ;
- obtenir un lien de décision dans l'UI pour approbation humaine.

Ne pas publier d'outil merge/deploy/rollback au MVP ; aucune approbation dans la sortie du modèle. Authenticité, audience et scopes vérifiés serveur ; pas de pass-through des tokens vers Git ; les résultats des outils, descriptions de fichiers ou commentaires de MR peuvent contenir des instructions malveillantes : les traiter comme données. Renvoyer liens et extraits expurgés, limiter contexte. Ne pas envoyer de code client à un fournisseur de modèle sans autorisation, contrat et choix de localisation adaptés.

Dans Claude Code/Codex : l'utilisateur demande « vérifie si mon application est à jour » puis « prépare la correction de ces dépendances » ; AppGuardian renvoie preuves, candidats et statut de la mission. La même mission et les mêmes règles existent hors MCP. L'IA n'est pas un composant indispensable pour l'exploitation.

## 12. Déploiement, observation et restauration (M4)

Le MVP n'orchestre pas un déploiement production. En phase M4, intégration à la plateforme existante, pas remplacement. Détecter merge → build → artefact → déploiement → état réel. Observation périodique et webhooks authentifiés ; distinguer statut provider et état de santé observable. Les checks sont non destructifs, cibles autorisées et cadence bornée ; ne pas promettre un APM complet.

Avant un changement automatisable : preuve d'une release précédente durable, procédure de retour testée sur même type d'infra, fenêtre autorisée, état initial sain, impact des migrations et des effets irréversibles, acteur responsable, plan de surveillance. Après : observer health checks, taux d'erreurs si connecteur fiable, version réellement déployée et fenêtre d'observation configurable. Définir seuils par application et distinguer incident corrélé d'une causalité prouvée.

Rollback n'est pas un simple git revert. Retour vers artefact précédent uniquement si schéma et données compatibles, procédure préautorisée et testée ; sinon alerte et escalade humaine. Pas de restauration DB ni down migration automatique, pas de suppression de données ni de relance infinie. Une sauvegarde n'est pas la preuve de restauration. En cas d'état inconnu, stopper les changements suivants. L'interface affiche explicitement « rollback non disponible » si nécessaire.

Option ultérieure gateway : intégration d'un reverse proxy/WAF existant, rate limiting, TLS, authentification centralisée et politiques par route, seulement selon besoins et autorisation. Ne résout pas les failles métier, droits inter-tenant, dépendances vulnérables ni interfaces non couvertes. Ce module a son propre threat model, haute disponibilité et plan de retour arrière ; ne pas le placer sur le chemin critique de tout le produit.

## 13. Campagnes multi-applications

Une campagne transforme une règle (ex. versions affectées d'un framework) en candidats par application. Simuler d'abord population, état déployé, propriétaire, impact, prerequis et exclusions. Geler liste et version de règle lors du lancement ; un nouveau candidat nécessite nouvelle vague ou validation selon politique.

Lots canaris sur applications explicitement choisies, plafond simultané par organisation/pool/app, fenêtres de maintenance, pause si seuil d'échecs ou preuve inconnue, escalade au propriétaire ; pas de transaction distribuée globale. Chaque PR garde tests, approbation, état et historique indépendants. Délai de remédiation et exceptions expirantes ; exporter les preuves pour RSSI et responsables. Tableau de bord par criticité, âge, couverture, versions déployées, correctifs préparés et effectivement livrés. Tous indicateurs ont dénominateur, fraîcheur et état inconnu.

## 14. Offline, réseau fermé et exploitation

Réutiliser les mécanismes V1 de bundles/catalogues. Ajouter manifest de bundle comprenant version de schéma, sequence monotone par canal, création/expiration, hashes, tailles, provenance, dépendances/versions d'outils, catalogue advisory/EOL, signature par clé autorisée hors ligne. Vérifier avant ingestion, anti-rejeu et rollback de catalogue sauf procédure exceptionnelle auditée. Quarantaine si archives hostiles, signature/format invalide, licence non autorisée, espace insuffisant. Horloge site vérifiée ; état stale si fraîcheur dépassée.

Le SI isolé peut utiliser GitLab, runners, Artifactory et miroirs internes. Pas de dépendance à SaaS, API modèle, DNS public ou télémétrie sortante. Mises à jour de dépendances disponibles localement uniquement ; si version cible absente, blocked_missing_artifact avec demande d'import. Mêmes gates de sécurité, pas de désactivation pour absence d'Internet. IA locale éventuelle hors MVP ou intégration via fournisseur configuré ; déterminisme reste utilisable.

SaaS : plafonds de stockage et calcul par org, bande passante, temps de build, nombre de previews, temps et tokens IA ; quotas mesurés et refus explicites. Une isolation de ressources empêche un dépôt hostile de saturer les autres locataires. Les problèmes de mémoire Git compressé et gros rapports signalés par Claude doivent faire partie du gate avant pilote. Cancellation détruit environnements et secrets ; les leases ne suffisent pas à empêcher la persistance d'un processus externe.

### Compose / déploiement

Conserver le Compose V1 (proxy, API, scheduler, Horizon, PostgreSQL, Valkey, UI, migrations). Ajouter profils opt-in : maintenance-worker et effect-dispatcher (processus Laravel dédiés, health check de progression), runner-host (hors stack de confiance, installation documentée), stockage artefacts existant ou adaptateur compatible, éventuellement mock provider uniquement en dev/tests. Ne jamais embarquer fausses capacités ou handlers factices dans prod. Images/version épinglées selon règle V1, secrets hors images, sauvegarde DB/artefacts/catalogues et exercice restauration incluant actions externes ambiguës, révocations et cleanup de previews. Pas de socket hôte exposé à Laravel ou à l'agent standard. Le Compose de dev démontre les flux ; pas preuve que l'isolation prod est acquise.

## 15. UI Quasar

- **Accueil créateur :** applications, dernier contrôle, version observée, actions urgentes, prochaine échéance, statut de maintenance et couverture. Langage compréhensible ; bouton « préparer la mise à jour ».
- **Fiche application :** onglets socle, environnement, risques, maintenance, recette, activité ; distinction source/production visible.
- **Fiche remédiation :** problème et impact, changement prévu, diff, résultats baseline/candidat, limites, lien MR, décision et état déploiement. Boutons seulement si autorisés et gates explicites.
- **Recette :** parcours, criticité, validation propriétaire, version et preuves. Import de tests en MVP ; enregistreur visuel ultérieur si nécessaire.
- **Entreprise :** portefeuille, filtres, campagnes, exceptions, connecteurs, agents, audit.
- **Configuration :** droits et capacités par app, niveau d'autonomie, état offline, budgets et fenêtres ; mode observation par défaut.

Pas de badge global « application sécurisée ». Quatre indicateurs indépendants : posture de sécurité observée, support du socle, couverture de vérification, état de déploiement. Chaque widget expose ce qui est connu/inconnu et la date.

## 16. Roadmap exécutable

Les phases M ne renumérotent pas les phases 0–7 V1. Avant de coder, Claude/Codex doit relire docs/backlog.md, ADR, schémas, tests et état réel du Git. Produire une matrice V1/V2, éviter doublons et identifier prérequis.

| Phase | Dépendances | Livrables et gate |
|---|---|---|
| V1 en cours | phases 0–2 et 3.1 annoncées | finir 3.2, inventaire, ingestion, données, UI, quotas, vraies preuves ; reprendre AC V1 |
| M0 cadrage/spikes | inventaire code actuel | ADR : modèle, états, permissions, isolation build, Git write, CI/import, EOL, test preview ; tests de faisabilité réels avant engagement |
| M1 maintenance observable | inventaire V1, catalogues CVE/EOL pertinents, connecteurs | rapprochement source/artefact, recalcul sans commit, preuves CI, candidats et priorisation ; GitLab + GitHub lecture, états inconnus |
| M2 remédiation assistée | sécurité mutation, M1 | patch Composer/npm déterministe, diff, révision, policy, approvals et PR/MR via provider ; pas fusion automatique |
| M3 recette indépendante | M2, runner validé | baseline/candidat, fixture, Playwright import/DSL minimal, evidence, gate ; démo MVP commercial |
| M4 exploitation bornée | M3, observation deployment | observation réelle, procédures rollback, auto-PR opt-in ; fusion éventuelle seulement après qualification séparée |
| M5 intégrations IA | API stable M1–M3 | CLI/MCP scoped, audit et tests injection ; modèle optional |
| M6 portefeuille | M1–M4 | campagnes, autonomie graduée, pilote on-prem/offline, métriques |
| ultérieur | revue indépendante et besoins validés | gateway, support stacks supplémentaires, migration framework assistée |

**Première stack commerciale proposée :** PHP/Laravel + Vue/npm avec PostgreSQL, et applications Node/npm conteneurisées réalisables avec le même runner ; un scénario GitLab et un scénario GitHub. Les apps Supabase/Next/Vercel nécessitent connecteurs et profils test dédiés ; ne pas les annoncer supportés tant que test réels non passés. Commencer par une application fixture puis une vraie application pilote autorisée. Garder V1 scanners universels pour posture passive, ne pas confondre couverture de détection et couverture de remédiation.

M0 doit choisir l'ordre précis entre M2 et M3 : on peut développer la publication en environnement de test, mais aucun changement automatique client avant gate M3. M2 sans M3 reste publication explicitement manuelle avec statut non vérifié, ou brouillon hors dépôt.

## 17. Tests et critères d'acceptation V2

Les AC ci-dessous sont **proposés et non exécutés**. Un critère est prouvé par test reproductible, versions et artefacts conservés, environnement déclaré. Les exigences V1 et AC originaux restent séparés.

| ID | Critère observable | Gate |
|---|---|---|
| AC-M01 | Inventaire d'une app sur vrai Git ; versions source et artefact contradictoires correctement distinguées | M1 |
| AC-M02 | Ajout d'une advisory fixture après scan, sans commit : candidat ouvert à partir des composants existants ; aucune duplication au rejeu | M1 |
| AC-M03 | Version EOL connue et donnée périmée/inconnue différenciées ; preuve et date visibles | M1 |
| AC-M04 | Import SBOM et rapport CI réel ; commit/digest et provenance conservés ; mismatched subject rejeté ou signalé | M1 |
| AC-M05 | Deux tenants : accès API, RLS SQL rôle application, workers, artefacts, import et export croisés refusés | Tous |
| AC-M06 | Diff patch Composer/npm avec lock cohérent et version ciblée ; refus de correction qui modifie auth/CI ou protections | M2 |
| AC-M07 | Modèle ou dépôt hostile propose exécution hors sandbox ou exfiltration : aucune capacité et aucun secret accessibles | M2/M3 |
| AC-M08 | Révision changée après approbation : effet refusé 409 ; compte/agent/credential révoqué contrôlé | M2 |
| AC-M09 | Timeout après PR créée : une seule PR, reprise par réconciliation, pas d'écrasement de branche | M2 |
| AC-M10 | Échec runner, catalogue absent ou build impossible : résultat unknown/blocked, pas sain | M3 |
| AC-M11 | Baseline et candidat testés sur deux DB isolées ; preuve même suite et fixture, résultats par parcours | M3 |
| AC-M12 | Régression intentionnelle d'un parcours critique : gate refuse la publication automatique | M3 |
| AC-M13 | Patch affaiblit un test ou remplace l'oracle : détecté, référentiel indépendant immuable | M3 |
| AC-M14 | Auth/RLS : tests utilisateur et rôle insuffisant, fixture deux tenants ; aucune donnée production accessible | M3 |
| AC-M15 | Dépôt hostile, fork bomb de fixture bornée, tar ou sortie volumineuse : limites respectées, autre job progresse, cleanup vérifié | M3 |
| AC-M16 | Kill runner pendant build et résultat tardif : lease/fence, cleanup, pas de preview oubliée ni effet dupliqué | M3 |
| AC-M17 | Pas de parcours critique ou baseline cassée : approbation automatique interdite, état explicite | M3 |
| AC-M18 | MR fusionnée mais production ancien digest : finding toujours ouvert ; nouveau digest attesté : corrigé déployé | M4 |
| AC-M19 | CI auto-déploie sur merge : action classifiée et bloquée sans autorisation production | M4 |
| AC-M20 | Échec de health check après release de test : incident, pause et retour testé si compatible ; migration incompatible bloque rollback automatique | M4 |
| AC-M21 | Tool MCP sans droit ou injection dans données : rejet audité, pas de mutation interdite | M5 |
| AC-M22 | Campagne sur plusieurs apps, canari échoue : pause, quotas respectés, reprise explicite | M6 |
| AC-M23 | Réseau air-gap : advisory/EOL import signé, correction avec miroir interne sans sortie Internet ; paquets manquants bloqués | M6 (prétest M1–M3) |
| AC-M24 | Backup/restauration après action externe et révocation : reconciliation et révocation réappliquées avant ouverture ; pas d'action en double | Avant pilote |
| AC-M25 | Démo créateur complète sans intervention technique pendant détection et préparation ; propriétaire lit et valide la preuve, limites visibles | M3 |
| AC-M26 | Vérification charge multi-tenant : budgets, files et latence définis après benchmark, absence de famine d'un petit tenant | Avant pilote |

### Pyramide et CI

PHP/Pest ou PHPUnit : permissions, transitions, policy, dedup, idempotence, expiration, outbox, vraies transactions PostgreSQL et Valkey en panne. Go : contrats typés, allowlist, limites, tests race, monotonicité, cancellation, fuzz parsing de rapports et manifests. Vue/Vitest : états inconnus, permissions, preuve et flows. Contract tests : exemples valides/invalides, champs inconnus rejetés selon contrat, compat agent/serveur. Intégration : mock provider pour erreurs et idempotence ; vrai Git/GitLab/GitHub sur dépôts dédiés pour capacités déclarées ; gVisor / VM réelle pour isolation ; Playwright sur fixtures réelles.

E2E : scénario positif, régression volontaire, baseline cassée, secret masqué, webhook rejoué, changement concurrent de commit, worker SIGKILL, partition réseau, DB/cache indisponible, rotation/révocation, air-gap. Les essais nuisibles se déroulent exclusivement en lab contrôlé et sous limites. Tests nightly lourds + smoke bloquant MR ; aucun xfail silencieux. Rapport par AC : code test, SHA, environnement, preuve, statut et limites. CI verte avec simulations ne vaut pas validation réelle provider ou audit de sécurité.

## 18. Démo de référence et mesure produit

**Scénario de démonstration reproductible :** une application de gestion créée avec un assistant IA, dépôt fixture Laravel/Vue, deux rôles et données synthétiques. Installer AppGuardian, détecter les versions, importer une advisory de test signée (clairement fictive) ciblant une dépendance ; ouvrir un candidat sans commit nouveau ; générer un vrai patch avec lock ; lancer les deux previews ; montrer un scénario régressif bloqué ; refaire correction valide ; afficher preuves, ouvrir une vraie PR/MR sur dépôt test autorisé ; simuler explicitement ou observer un déploiement test séparé selon connecteurs présents. Aucune capture fictive présentée comme production.

Métriques à mesurer sur pilote, sans cible commerciale inventée : temps d'onboarding, proportion d'apps avec inventaire et environnement attestés, temps détection→plan→PR→déploiement, proportion de correctifs vérifiés, faux positifs, régressions bloquées, abandon, coût runner/app, charge par tenant, taux d'intervention humaine. Mesurer aussi les inconnues. Comparer au workflow CI existant en réutilisant ses preuves. Le gain est la maintenance menée à terme de façon traçable, non le nombre de scanners.

## 19. Décisions et risques à arbitrer avant développement

| ADR V2 proposée | Décision attendue |
|---|---|
| MV2-01 | Frontière MVP commercial : Composer/npm, PR/MR vérifiée sans auto-merge |
| MV2-02 | Isolation build/test : VM ou runtime retenu après tests adversariaux ; séparation scanner/runner |
| MV2-03 | Moteur deterministic : Renovate vs adaptateurs package manager et licences |
| MV2-04 | Modèle de preuves et liaison commit/digest/environnement |
| MV2-05 | États, idempotence et invalidation des approbations |
| MV2-06 | Recettes indépendantes, données synthétiques et responsabilité propriétaire |
| MV2-07 | Connecteurs prioritaires et capacité effective prévisualisation |
| MV2-08 | Offline : distribution signée, licences, orchestration de miroirs |
| MV2-09 | Frontière IA/MCP, confidentialité, contrats fournisseurs, budgets |
| MV2-10 | Politique d'autonomie, rollback, protection gateway hors MVP |

Risques majeurs : multiplication des environnements de build et coût, impossibilité de reproduire une app sans documentation, autorisation Git excessive, tests générés tautologiques, état prod inconnu, dépendance aux fournisseurs, données sensibles dans artefacts, mécanismes de rollback incompatibles DB, perte de contrôle d'un runner. Les traiter comme conditions d'éligibilité et non comme limitations masquées. Revue indépendante de sécurité avant pilote réel ; aucun claim de conformité ou garantie de sécurité par le seul test.

## 20. Consigne directement transmissible à Claude Code / Codex

> Lis le dossier V1, cet addendum V2 et les ADR/backlogs du dépôt. La vision validée est AppGuardian comme plateforme de maintenance continue des applications créées avec l'IA et des applications métier existantes, pas un scanner supplémentaire.
>
> Commence par identifier l'état exact des phases 0–3, les contrats et les écarts. Termine la tranche 3.2 en réutilisant le code et sans casser les tests existants. Prépare ensuite une matrice des impacts V2 par fichier/module, les ADR MV2 proposées, les prérequis V1, et un backlog M0–M6 avec critères AC-Mxx. Ne considère pas les propositions techniques de cet addendum comme déjà approuvées.
>
> Pour M0, démontre la faisabilité du runner de build/test isolé, des parcours baseline/candidat et d'un vrai connecteur de PR/MR dans un dépôt de test autorisé. Présente les preuves, limites, coûts, choix et alternatives avant d'étendre l'agent à l'exécution de code client. N'implémente pas une gateway, ni une fusion/déploiement autonome, ni un shell IA.
>
> Le premier objectif commercial M1–M3 doit prouver : détecter une CVE ou fin de support sans nouveau commit, préparer un vrai patch, exécuter une recette fonctionnelle indépendante, bloquer une régression, ouvrir une PR/MR approuvée et distinguer ce qui est corrigé dans le code de ce qui est effectivement déployé. Préserve l'isolation multi-tenant, les leases/générations, le fonctionnement offline et l'audit. Réutilise les rapports Sonar/Checkmarx/SBOM existants au lieu de les remplacer.
>
> Avant toute nouvelle phase, écris les tests d'acceptation, fais échouer les cas négatifs attendus, exécute la CI et les essais réels nécessaires, documente les AC partiels et les limitations. Demande validation des ADR et des changements de périmètre. Aucun succès simulé présenté comme réel.

## 21. Références techniques à consulter pendant M0

- Version en vigueur des ADR et contrats V1 du dépôt AppGuardian (source prioritaire pour le code existant).
- Playwright : https://playwright.dev/docs/codegen ; https://playwright.dev/docs/auth (état de session sensible).
- MCP : https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization ; https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices (vérifier la révision retenue et sa compatibilité avant intégration).
- Examiner les documentations officielles et licences des fournisseurs Git, CI, scanners, advisory, Renovate et runtime sélectionnés au moment de M0. Les connecteurs ne sont pas déclarés compatibles sur la seule base de ce dossier.

**Fin de l'addendum.** Aucune modification du code source ni exécution des nouveaux tests n'est revendiquée par ce document.
