# Backlog technique

Une phase ne commence qu'une fois la précédente vérifiée. Référence : dossier, sections 16 et 17.

## Phase 0 — Spikes et contrats : terminée

Contrats, versions épinglées, scanners hors ligne, sandbox, signature de bundle. Preuves : `docs/spikes/phase-0.md`.

## Phase 1 — Socle : terminée

| Critère | Preuve |
|---|---|
| AC-01 isolation entre organisations | `TenantIsolationTest` (toutes les routes), démonstration |
| AC-02 RLS, contexte résiduel, clés étrangères | `SchemaSecurityTest` |
| AC-17 rôles et audit, **partiel** | `TenantIsolationTest` ; politiques et exceptions en phase 6 |
| Connexion, interface, base réelle, bootstrap | `AuthTest`, `tests/e2e/install.sh` |

## Phase 2 — Protocole agent : terminée

| Critère | Preuve |
|---|---|
| AC-03 enrôlement | `LeaseProtocolTest::test_ac03_*` |
| AC-04 claim concurrent | `test_ac04_*`, `test_pool_quota_is_exact_under_concurrency` |
| AC-05 reprise et fencing | `test_ac05_*`, démonstration avec SIGKILL |
| AC-06 heartbeat et annulation | `test_ac06_*`, `agent/internal/lease`, démonstration |
| AC-07 idempotence et outbox | `test_ac07_*` |
| AC-08 refus local | `agent/internal/executor` `TestAC08*` |
| AC-18 perte de Redis, purge | `test_ac18_*`, démonstration. L'arrêt de l'agent **pendant** un envoi est simulé côté serveur : l'agent n'envoie pas encore d'artefact |

## Revue des phases 0 à 2 : validée le 1er janvier 2027

Rapport : `docs/revues/revue-phases-0-2.md`. Ses six propositions sont acceptées.

## Phase 3 — Inventaire source : en cours

Tranche 1, côté agent : terminée. Le serveur ne crée pas encore de mission `repository.scan`.

- [x] Lanceur de sandbox `guardian-sandbox` (ADR-024), sonde à chaque démarrage
- [x] Liste locale de dépôts autorisés (ADR-025)
- [x] Récupération Git séparée du scanner ; aucun jeton ni adresse transmis
- [x] Handler `repository.scan` : Syft, Trivy, Gitleaks, normalisation, couverture par écosystème
- [x] Envoi du SBOM en artefact par l'agent

Tranche 2, côté serveur :

- [ ] `connections`, `resources`, `snapshots`, composants, findings ; ingestion idempotente, couverture recalculée par le serveur
- [ ] Type `repository.scan` au registre, route de lancement, autorisations et audit
- [ ] Quota de stockage par organisation ; course entre envoi et purge ; AC-18 avec un agent réellement tué pendant l'envoi
- [ ] Résultats de plus de 900 Kio : aujourd'hui `LIMIT_EXCEEDED`, à passer en artefact
- [ ] `connection.verify`, avec alerte si le jeton GitLab autorise l'écriture
- [ ] Affectation des connexions serveur ↔ agent ; motifs de `scope_id` et `cursor` resserrés au contrat
- [ ] Interface : snapshots, composants et constats ; `repository.scan` dans la démonstration

| Critère (source) | État |
|---|---|
| AC-09 SBOM et findings liés au commit | Prouvé côté agent ; ingestion absente |
| AC-10 panne, délai, rapport invalide, base absente | Prouvé côté agent ; règle « jamais résolu à tort » côté serveur à faire |
| AC-15 canary | Prouvé côté agent ; base, API et stockage du serveur à faire |
| AC-16 entrée hostile | Prouvé (`make test-sandbox`), sauf bombe de décompression Git (ADR-025) |

## Phase 4 — Parc et images

- [ ] `repository.discover` et GitHub App, découverte paginée, OCI par digest et plateforme (Trivy refuse l'archive `.tar` : extraction sûre)
- [ ] Import CycloneDX (version à figer), associations application/environnement
- [ ] AC-09 image, AC-11, AC-12, AC-21

## Phase 5 — Hors ligne

- [ ] Miroir, bundles signés, activation atomique, fraîcheur, fins de support
- [ ] Revue juridique de la redistribution de `trivy-db` ; capture réseau en site isolé
- [ ] AC-13

## Phase 6 — Gouvernance

- [ ] Cycle de vie des findings, politiques, exceptions, notifications, jetons machine, `guardian-cli gate`
- [ ] AC-14, AC-17 complet, AC-20 complet

## Phase 7 — Pilote

- [ ] Sauvegarde ordonnancée, rétention, alerte ; restauration mesurée sur volume réaliste
- [ ] Récupération Git dans un processus à mémoire bornée (ADR-025)
- [ ] Métriques, charge, revue de sécurité indépendante, licences
- [ ] arm64 réel ; signature et SBOM de nos images ; PHP 8.5
- [ ] AC-19 complet, AC-22

## Dette connue des phases 1 et 2

- [ ] Gestion des membres dans l'interface ; commande de retrait d'un membre
- [ ] Changement et réinitialisation de mot de passe ; durée maximale de session ; MFA et SSO (P1)
- [ ] Audit des tentatives d'accès entre organisations
- [ ] Mesure de charge : 1000 missions, cinq agents, p95 du claim < 500 ms
- [ ] Interface : un jeton d'enrôlement se révoque par l'API seulement
- [ ] CI : analyse de sécurité et SBOM de nos images, `.gitlab-ci.yml`
