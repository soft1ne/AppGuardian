# Rapport des spikes de la phase 0

Exécuté le 1er janvier 2027 sur Linux amd64. Données SYNTHETIC ; base Trivy réelle du 31 décembre 2026.
Preuves brutes : `evidence/`. Reproduction : `make spike` (voir `spikes/phase0/`).

| Spike | Résultat | Preuve |
|---|---|---|
| Trivy 0.77.0, Syft 1.58.0, Gitleaks 8.30.1 épinglés, hors ligne | Réussi | `scanner-summary.json` |
| Sandbox gVisor sans réseau, non-root, FS en lecture seule | Réussi | `sandbox-probe.txt` |
| Fixture OCI amd64/arm64 par digest | Réussi | `oci-digests.txt` |
| Signature de bundle Ed25519, anti-downgrade, archives hostiles | Réussi (17 cas) | `spikes/phase0/bundle` |
| PHP 8.4 / Laravel 13 / PostgreSQL 18 / Valkey 9 / Go 1.27 / Quasar 2 | Réussi | suites de tests du dépôt |
| Licences | Inventaire fait, **revue juridique requise** | `docs/licences.md` |

## Constats à retenir pour la phase 3

1. **Trivy 0.77 refuse une archive OCI `.tar`** (`unable to open … as an OCI Image`). Il faut un OCI layout **extrait**. Syft lit l'archive. Le fetcher devra donc extraire lui-même, avec les contrôles anti-traversal.
2. Trivy doit recevoir `--cache-backend memory` pour que la base reste montée en lecture seule.
3. Sans base, Trivy sort en erreur et n'écrit aucun rapport. L'adaptateur doit exiger la présence du rapport, pas seulement le code retour.
4. Syft 1.58 émet du CycloneDX **1.7** par défaut. La version acceptée à l'import (phase 4) doit être décidée et figée avec `-o cyclonedx-json@<version>`.
5. La base Trivy fait environ 2 Gio décompressée (150 Mio compressée). La limite de bundle décompressé (8 Gio) convient ; prévoir l'espace disque de deux versions par agent.
6. `gitleaks --redact=100` remplace `Secret` et `Match` par `REDACTED` : aucun canary dans les sorties ni les journaux.
7. Le contrôle positif (même sonde hors sandbox) est indispensable : il a révélé une assertion initialement creuse.

## Limites de ces preuves

- Testé sur amd64 seulement. Les digests arm64 existent, mais rien n'a été exécuté sur arm64.
- gVisor a été testé avec la plateforme `systrap` et cgroup v1, via Docker. Les profils seccomp/AppArmor de l'hôte cible n'ont pas été évalués.
- La sonde vérifie dix vecteurs d'évasion courants. Ce n'est pas un pentest. Le SaaS public reste bloqué jusqu'à une revue de sécurité indépendante.
- L'absence de réseau est imposée par le runtime. Une capture DNS/egress en environnement air-gap complet reste à faire en phase 5 (AC-13).
