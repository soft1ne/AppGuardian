# Spikes M0

**Code jetable**, sur données SYNTHETIC. Il ne fait pas partie du produit, n'est pas maintenu et ne doit pas être réutilisé tel quel. Résultats : `docs/revues/m0.md`.

| Dossier | Question | Entrée |
|---|---|---|
| `recalcul/` | Une SBOM conservée suffit-elle à retrouver les failles ? | `main.go gen`, `rebuild_test.go.txt` (par `go test -overlay`), `compare.py`, `source_package.py` |
| `resolveur/` | Peut-on calculer un correctif sans réseau libre ni exécution de code ? | `fix.py`, `hostile.sh` ; `relay.go` et `sandbox.sh` |
| `atelier/` | Application d'essai sans CI ni test, **volontairement vulnérable** | — |
| `execution/` | Les modes géré et délégué peuvent-ils partager contrat et juge ? | `gere.sh`, `comparer.sh`, `falsifications.sh`, `gitlab-ci.yml` |
| `publicateur/` | Peut-on publier une seule MR avec des droits minimaux ? | `preparer.sh`, `essais.sh`, `etat.sh`, `observer.sh` |

Prérequis : Docker avec un runtime gVisor nommé `runsc-net`, réseau `m0-iso` interne sans passerelle, relais `m0-relay`, image `m0-tests` (Playwright et son module Node), base Trivy, GitLab jetable de `tests/gitlab`.
Jamais sur un GitLab utilisé : `preparer.sh` crée des projets, des jetons et un runner qui accède au Docker de la machine.
