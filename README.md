# AppGuardian

Suivi des risques logiciels d'un parc applicatif, en SaaS ou On-Premise, y compris sans accès Internet.

**État : phases 0 à 2.** Le socle multi-tenant et le protocole des agents fonctionnent. **Aucune analyse n'existe encore** : les scanners arrivent en phase 3. Ne pas utiliser en production (voir `docs/backlog.md`).

| Dossier | Contenu |
|---|---|
| `AppGuardian_Dossier_Conception_Technique.md` | Référentiel technique |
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

`make help` liste les autres commandes.

## Installer

Voir `docs/runbooks/installation.md`, puis `docs/runbooks/agent.md` pour chaque zone.
