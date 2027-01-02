# Pereniq

Anciennement AppGuardian ; installation existante : `docs/runbooks/changement-de-nom.md`.

Suivi des risques logiciels d'un parc applicatif, en SaaS ou On-Premise, y compris sans accès Internet.

**État : V1 close, M1 (plan de maintenance) et M2 (corrections) validées, avec les réserves de `docs/reserves.md`.** Pereniq lit un dépôt GitLab ou GitHub et les images annoncées par la CI. Il en tire un plan : ce qui est à corriger, à mettre à jour, à anticiper, et ce qui n'a pas pu être évalué. Il surveille les nouvelles failles sans activité Git. Il prépare des corrections npm et Composer, proposées en brouillon après l'accord d'une personne ; il ne fusionne et ne déploie jamais. Ne pas utiliser en production (voir `docs/backlog.md`).

| Dossier | Contenu |
|---|---|
| `AppGuardian_Dossier_Conception_Technique.md` | Référentiel technique |
| `AppGuardian_Addendum_Conception_V2.md` | Addendum V2 : maintenance continue. Finalité validée, choix techniques à valider |
| `docs/revues/analyse-v2.md` | Analyse de la V2 et roadmap, validées avec ajustements |
| `docs/revues/m0.md` | Preuves de M0 et décisions attendues avant M1 |
| `docs/revues/m1.md` | Résultats de M1, limites et décisions pour M2 |
| `docs/revues/correspondance-criteres.md` | Devenir de chaque critère V1 et V2 |
| `AGENTS.md` | Invariants et règles de travail |
| `docs/` | Décisions (`adr/`), suivi (`backlog.md`), exploitation (`runbooks/`), spikes |
| `contracts/` | OpenAPI et schémas JSON, source unique pour PHP, Go et TypeScript |
| `backend/` | API et tâches Laravel |
| `agent/` | Agent Go et outil local `pereniq-cli` |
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

Les démonstrations d'analyse et de maintenance utilisent gVisor et les scanners réels ; elles demandent root, `RUNSC` et `TRIVY_DB_DIR` :

```bash
make demo-scan
```

```bash
make demo-maintenance
```

`make help` liste les autres commandes.

## Installer

Voir `docs/runbooks/installation.md`, puis `docs/runbooks/agent.md` pour chaque zone.
