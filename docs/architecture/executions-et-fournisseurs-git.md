# Exécutions déléguées et gérées, fournisseurs Git

Statut : **proposition de M0**, à transformer en ADR-036, 038 et 040. Rien n'est développé.

## 1. Une seule chaîne, deux exécuteurs

```mermaid
flowchart LR
  P[Résolveur<br/>propose] --> D[Demande de validation]
  D --> G[Exécuteur géré<br/>gVisor]
  D --> C[Exécuteur délégué<br/>CI du client]
  G --> E[Preuve]
  C --> K[Collecteur<br/>identité signée] --> E
  E --> J[Juge commun<br/>serveur]
  J --> A[Approbation humaine]
  A --> W[Publicateur<br/>MR en brouillon]
  W --> X[Suivi du déploiement]
```

| Élément | Commun aux deux modes | Propre à un mode |
|---|---|---|
| Demande | Commits, empreintes des verrous, empreinte des parcours, limites | — |
| Parcours validés | Même fichier, même moteur | — |
| Preuve | Même schéma : sujet, construction, résultat par parcours | Niveau : `observed` ou `ci_attested` |
| Verdict | Même code, côté serveur, jamais chez l'exécuteur | — |
| Politique | Même politique ; elle peut exiger un niveau minimal | — |
| Transport | — | Mission agent typée, ou job CI avec identité OIDC |

Une preuve ne vaut que pour **cette** demande : base, candidat, parcours et identifiant doivent tous concorder. Tout le reste donne `inconnu` ou `refusé`.

## 2. Quatre opérations, quatre composants

| Opération | Réseau | Secret | Exécute du code client |
|---|---|---|---|
| **Produire** (résolveur) | Relais de registres | Aucun | Non voulu, donc sandbox |
| **Vérifier** (exécuteur) | Relais pour construire, **rien** pour exécuter | Aucun | Oui, en sandbox |
| **Approuver** (serveur) | — | — | Non |
| **Publier** (publicateur) | Hôte Git seul | Jeton d'écriture | Jamais |

L'approbation porte sur l'empreinte exacte : projet, base, fichiers, contenu, parcours, verdict, cible et échéance. Un seul élément change, elle tombe.
Une approbation sans verdict « vérifié » est possible si la politique le permet, mais la MR le dit dans son titre. Aucune fusion ni mise en production automatique.

## 3. Exécuteur géré minimal

- Processus et machine distincts du serveur et du lanceur de scanners. Type de mission fermé `application.validate`, sans commande libre.
- Construction : gVisor, relais seul, sans script d'installation. Un projet qui en exige donne « construction non prise en charge », jamais une exception.
- Exécution : nouveau conteneur, **aucun réseau externe**, base propre à chaque passage, données factices.
- Tests : troisième conteneur. L'application ne voit ni les parcours, ni le résultat.
- Bail, génération, annulation et nettoyage : protocole actuel, inchangé.
- Profils MVP : Node (avec Vue, React ou autre interface construite) et PHP/Laravel. Détection par fichiers connus. Le reste est « non pris en charge ».

[Railpack](https://github.com/railwayapp/railpack) (MIT) sait détecter et construire, mais il s'appuie sur BuildKit, lancé en conteneur privilégié dans sa documentation : incompatible avec nos invariants en l'état.

## 4. Fournisseurs Git

Le domaine ne connaît ni GitLab ni GitHub. Il manipule un dépôt, une révision, une proposition et un déploiement.

| Port | Opérations | GitLab | GitHub |
|---|---|---|---|
| `SourceReader` | Vérifier la connexion, lister, résoudre une référence, lire un commit | Fait pour l'essentiel | App, `contents: read` |
| `ProposalPublisher` | Publier un commit approuvé, retrouver une proposition | `write_repository` et options de push | `contents: write` et `pull_requests: write` |
| `EvidenceCollector` | Lire une preuve CI, vérifier l'identité signée | Job et jeton OIDC | Actions et jeton OIDC |
| `DeploymentReader` | Lire les déploiements déclarés | Environnements | Déploiements |

Partagé, hors des adaptateurs : liste locale de dépôts, commit déterministe, refus d'écraser, politique de fichiers, rapprochement après coupure, erreurs normalisées, audit. Lecture par Git : code commun.
Une **suite de tests de contrat unique** s'applique à chaque adaptateur, contre un simulateur puis contre l'hôte réel. GitLab n'est refactoré qu'au moment d'ajouter GitHub, sans changer les tests existants.

## 5. Hors ligne

GitLab, runner, miroir npm et Composer, base Trivy et exécuteur géré fonctionnent dans la zone isolée. Le relais pointe vers le miroir interne. Un paquet absent bloque le correctif avec son motif.
