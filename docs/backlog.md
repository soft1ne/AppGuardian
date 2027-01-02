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
| AC-18 perte de Redis, purge | `test_ac18_*`, démonstration. |

## Revue des phases 0 à 2 : validée le 1er janvier 2027

Rapport : `docs/revues/revue-phases-0-2.md`. Ses six propositions sont acceptées.

## Phase 3 — Inventaire source : validée le 1er janvier 2027

Rapport : `docs/revues/phase-3.md`, validé sous réserve des limites qu'il décrit. Le connecteur GitLab n'est **pas** déclaré opérationnel avant un essai sur une vraie instance.

| Critère (source) | Preuve |
|---|---|
| AC-09 SBOM et constats liés au commit, outils versionnés | `InventoryTest`, `make demo-scan` |
| AC-10 panne, délai, rapport invalide, base absente | `InventoryTest`, `agent/internal/scan`, `make demo-scan` |
| AC-15 canari | `LogConfidentialityTest`, `make test-sandbox`, `make demo-scan` |
| AC-16 entrée hostile | `make test-sandbox`, `agent/internal/isolate`, `make demo-scan` |
| AC-18 agent perdu pendant un envoi | `LeaseProtocolTest`, `make demo-scan` |

Reste ouvert :

- [x] Essai sur une véritable instance GitLab : CE 19.6.4, voir `tests/gitlab/README.md`
- [x] Attributions et exécutions comptées séparément (ADR-030)
- [ ] Secrets dans `package-lock.json` et `go.sum`, exclus par les règles de Gitleaks
- [ ] Détacher un dépôt, supprimer une connexion
- [ ] Paquet Python dont le nom contient un point : présent deux fois dans l'inventaire (trouvé en M0)

## Clôture V1 et M0 : validés le 2 janvier 2027

Roadmap validée avec ajustements : `docs/revues/analyse-v2.md`. Critères : `docs/revues/correspondance-criteres.md`. Preuves et décisions : `docs/revues/m0.md`.
Les phases 4 à 7 ci-dessous sont réparties dans les lots M ; elles restent ici comme liste de contrôle.

## M1 — Veille et plan de maintenance : terminée, à valider

Cadre : ADR-029, 033, 034, 039, 043. Résultats, limites, décisions : `docs/revues/m1.md`. **M2 ne commence pas sans validation.**

- [x] T1 Données et contrats : bundles, jetons machine, imports, déploiements, expositions, fins de support, actions, alertes
- [x] T2 Recalcul : lecture d'un artefact d'entrée, conversion isolée, Trivy sur SBOM, matrice de couverture, noms Python
- [x] T3 Serveur : import CI, déploiements, expositions, conservation des versions en service
- [x] T4 Veille : planification, base plus récente, catalogue signé, alertes uniques, e-mail
- [x] T5 Plan de maintenance : priorités explicables, limites, éligibilité à une future correction
- [x] T6 Interface pour un créateur, preuves pour un expert
- [x] T7 Fournisseurs Git : découverte paginée GitLab, GitHub en lecture, même suite de contrat
- [x] T8 Démonstration complète, critères, limites, décisions pour M2

- [ ] Qualification GitHub sur dépôts privés et par offre : attend un jeton et des dépôts de test
- [ ] ADR-040 et politique des PR sans branche protégée : attendent une décision

À prouver avant M3 : avant/après sur Laravel, archives Composer comprises.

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
