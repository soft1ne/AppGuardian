# Ouvrir une PR sur un dépôt privé GitHub gratuit : peut-on le faire sûrement ?

**Réponse courte : oui, mais sous conditions, et sans garantie native.** GitHub ne sait pas limiter un jeton à « créer une branche ». La garantie doit venir de nous. Si une condition manque, on revient au correctif à télécharger.

## Faits vérifiés dans la documentation source de GitHub

| Fait | Source |
|---|---|
| Branches protégées et règles : dépôts publics pour tous ; privés avec Pro, Team ou Enterprise seulement | `data/reusables/gated-features/protected-branches.md`, `repo-rules.md` |
| Créer une référence, **la déplacer**, et **fusionner** demandent le même droit : `contents: write` | `server-to-server-permissions.json` |
| Ouvrir une PR demande `pull_requests: write` seulement | Idem |
| Modifier un workflow demande en plus `workflows: write` | Idem |
| Créer (`POST …/git/refs`) et déplacer (`PATCH …/git/refs/{ref}`) une référence sont deux appels différents | `git.json` |
| `[skip ci]` bloque `push` et `pull_request`, **pas** `pull_request_target` | `skip-workflow-runs.md` |
| Forker demande `administration: write` ou la création de dépôts côté destination | `server-to-server-permissions.json` |

À vérifier sur un vrai dépôt : brouillons de PR en privé gratuit, refus 422 si la branche existe, prévisualisations des hébergeurs.

## Opération par opération

| Opération | Droit GitHub | Risque propre | Position |
|---|---|---|---|
| Créer une branche dédiée | `contents: write` | Un workflow `on: push` sans filtre de branche, ou un hébergeur, peut s'exécuter **avec les secrets du dépôt** | Possible sous conditions |
| Ouvrir la PR | `pull_requests: write` | `pull_request_target`, prévisualisation | Possible sous conditions |
| Modifier la branche principale | `contents: write` | Production | **Jamais** |
| Fusionner | `contents: write` | Production | **Jamais** au MVP |
| Déployer | `deployments: write` | Production | **Jamais**, droit non demandé |

Le point dur : accorder la première ligne accorde techniquement les troisième et quatrième.

## Solutions comparées

| Solution | Peut toucher `main` ? | Effort du créateur | Avis |
|---|---|---|---|
| A. Jeton d'écriture confié au publicateur | Oui, si le publicateur est compromis | Un clic | Insuffisant seul |
| **B. A, plus un garde d'écriture séparé** | Oui, si le **garde** est compromis | Un clic | **Recommandé** |
| C. Fork chez nous, PR depuis le fork | Non | Un clic | Écarté : copie du code privé chez nous et droits plus larges |
| D. Le créateur crée la branche, nous ouvrons la PR | Non : `pull_requests: write` suffit | Élevé | Possible pour un utilisateur averti |
| **E. Correctif à télécharger** | Non : aucun droit | Moyen | **Repli, toujours disponible** |

### Le garde d'écriture (B)
Un très petit processus, seul détenteur du jeton. Il n'accepte que quatre appels, écrits en dur : créer un objet Git, créer une référence **nouvelle** sous `refs/heads/appguardian/`, ouvrir une PR, lire. Le déplacement de référence, la fusion, la suppression et le déploiement n'existent pas dans son code.
- Jeton d'installation limité au dépôt et aux deux droits, demandé pour une seule publication.
- Après l'écriture, il relit la branche principale. Si elle a bougé pendant l'opération, il alerte.
- Le droit `workflows` n'est jamais demandé : GitHub refuse alors toute modification d'un workflow.

## Conditions à réunir, sinon repli E

| # | Condition | Vérification |
|---|---|---|
| 1 | Le créateur autorise l'écriture pour **ce** dépôt, après avoir lu que GitHub ne protège pas sa branche principale | Consentement daté |
| 2 | Aucun workflow ne s'exécute sur nos branches avec des secrets : pas de `pull_request_target`, filtres de branche présents, ou `[skip ci]` | Lecture des workflows |
| 3 | L'hébergeur ne met pas en production depuis une branche quelconque | Déclaré par le créateur ; inconnu = refus |
| 4 | Contenu limité aux manifestes et fichiers de verrouillage | Politique de fichiers |
| 5 | Le correctif publié est exactement celui qui est approuvé | Empreinte |
| 6 | La branche n'existe pas encore | Refus d'écraser |

## Par offre

| Dépôt | Politique proposée |
|---|---|
| Public, ou privé avec Pro, Team, Enterprise, **branche protégée** | PR possible : garde, plus garantie native |
| Mêmes offres, branche **non** protégée | Conseiller la protection ; sinon comme un privé gratuit |
| **Privé gratuit** | Écriture désactivée par défaut ; PR possible si les six conditions sont réunies |
| Toute offre, condition manquante ou inconnue | Correctif à télécharger |

## À prouver en M2, avant d'activer B
Un vrai dépôt privé gratuit ; tentative d'écriture sur `main` à travers le garde, avec un témoin qui réussit sans lui ; workflow piégé ; coupure entre branche et PR. Sans ces preuves, seul E est livré.
