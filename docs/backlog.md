# Backlog technique

Une phase ne commence qu'une fois la précédente vérifiée. Référence : dossier, sections 16 et 17.

## Phase 0 — Spikes et contrats : terminée

Contrats, versions épinglées, scanners hors ligne, sandbox, signature de bundle. Preuves : `docs/spikes/phase-0.md`.

## Phase 1 — Socle : terminée

| Critère | Preuve |
|---|---|
| AC-01 isolation entre organisations | `TenantIsolationTest` (toutes les routes), démonstration |
| AC-02 RLS, contexte résiduel, clés étrangères | `SchemaSecurityTest` |
| AC-17 rôles et audit, **partiel** | `TenantIsolationTest` ; politiques et exceptions en phase 4 |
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

## Phase 3 — Scans et inventaire : à faire

- [ ] Décider la sandbox de production (ADR-013) **avant** d'écrire l'exécuteur
- [ ] `resources`, `snapshots`, composants, findings, ingestion idempotente
- [ ] Handlers `connection.verify`, `repository.discover`, `repository.scan`, `image.scan`
- [ ] Fetcher séparé du scanner ; extraction OCI sûre (Trivy refuse l'archive `.tar`)
- [ ] Envoi d'artefacts par l'agent, validation du résultat par le schéma avant envoi
- [ ] Affectation des connexions serveur ↔ agent (aujourd'hui : configuration locale seule)
- [ ] Remplacer `diagnostic.ping` par `repository.scan` sur fixture dans la démonstration (étape 6 de la section 17.1)
- [ ] AC-09, AC-10, AC-11, AC-12, AC-15, AC-16

## Phase 4 — Politiques et CI : à faire

- [ ] Politiques, exceptions, gate, jetons machine, import CycloneDX (version à figer), `guardian-cli gate`
- [ ] AC-14, AC-17 complet

## Phase 5 — Hors ligne : à faire

- [ ] Miroir, bundles signés, activation atomique, fraîcheur, EOL
- [ ] Revue juridique de la redistribution de `trivy-db`
- [ ] AC-13

## Phase 6 — Durcissement : à faire

- [ ] Sauvegarde et restauration testées, rétention, métriques, charge, revue de sécurité indépendante
- [ ] Exécution réelle sur arm64 ; signature et SBOM de nos images
- [ ] AC-19, AC-20

## Dette connue des phases 1 et 2

- [ ] Gestion des membres dans l'interface (routes à définir)
- [ ] Limitation par adresse IP derrière le reverse proxy de l'exploitant
- [ ] Réinitialisation de mot de passe, MFA et SSO (P1)
- [ ] Mesure de charge : 1000 missions, cinq agents, p95 du claim < 500 ms
- [ ] Interface : un jeton d'enrôlement se révoque par l'API seulement
