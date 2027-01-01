# AppGuardian

Suivi des risques logiciels d'un parc applicatif, en SaaS ou On-Premise, y compris sans accès Internet.

**État : phases 0 à 3 validées. Suite proposée dans `docs/revues/analyse-v2.md`, à valider.** AppGuardian analyse un dépôt GitLab depuis l'interface : dépendances, socles, CVE et secrets. Aucun essai n'a encore eu lieu sur une véritable instance GitLab. Ne pas utiliser en production (voir `docs/backlog.md`).

| Dossier | Contenu |
|---|---|
| `AppGuardian_Dossier_Conception_Technique.md` | Référentiel technique |
| `AppGuardian_Addendum_Conception_V2.md` | Addendum V2 : maintenance continue. Finalité validée, choix techniques à valider |
| `docs/revues/analyse-v2.md` | Analyse de la V2 et roadmap, validées avec ajustements |
| `docs/revues/m0.md` | Preuves de M0 et décisions attendues avant M1 |
| `docs/revues/correspondance-criteres.md` | Devenir de chaque critère V1 et V2 |
| `AGENTS.md` | Invariants et règles de travail |
| `docs/` | Décisions (`adr/`), suivi (`backlog.md`), exploitation (`runbooks/`), spikes |
| `contracts/` | OpenAPI et schémas JSON, source unique pour PHP, Go et TypeScript |
| `backend/` | API et tâches Laravel |
| `agent/` | Agent Go et outil local `guardian-cli` |
| `frontend/` | Interface Quasar |
| `deploy/` | Images, Compose, scripts |

## Développer

Prérequis : Docker avec Compose et Buildx, Node 26, pnpm 10, Go 1.27.

```bash
make setup
```

```bash
make lint test
```

La démonstration construit les images, tue un agent en pleine mission et vérifie la reprise par un second :

```bash
make demo
```

La démonstration d'analyse utilise gVisor et les scanners réels ; elle demande root, `RUNSC` et `TRIVY_DB_DIR` :

```bash
make demo-scan
```

`make help` liste les autres commandes.

## Installer

Voir `docs/runbooks/installation.md`, puis `docs/runbooks/agent.md` pour chaque zone.
