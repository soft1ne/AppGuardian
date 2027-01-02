# Application GitHub sans CI ni tests

Étude sur documentation officielle et sur l'application d'essai. **Aucune GitHub App n'a été créée.**

## Parcours visé

| Étape | Ce que fait le créateur | Ce que fait AppGuardian |
|---|---|---|
| 1. Connecter | Installe l'application GitHub et choisit **un dépôt** | Lecture seule |
| 2. Comprendre | Rien | Détecte PHP, Laravel, Node ou Vue ; analyse ; annonce en clair ce qui est pris en charge |
| 3. Dire où ça tourne | Choisit l'hébergeur, ou « je ne sais pas » | Production **inconnue** tant que rien ne la prouve |
| 4. Décrire | Valide 3 à 7 phrases ([tests assistés](../architecture/tests-assistes.md)) | Construit et explore en mode géré |
| 5. Corriger | Lit une page : problème, changement, résultat avant/après | Prépare et vérifie |
| 6. Accepter | Autorise l'écriture **à ce moment-là**, puis approuve | Ouvre une pull request en brouillon |
| 7. Mettre en ligne | Fusionne et déploie lui-même | Suit jusqu'à la version en service |

Aucune CI n'est demandée ni ajoutée. L'essai l'a fait jusqu'à l'étape 5 sur une application sans CI, hors GitHub.

## Points durs

| Constat | Conséquence |
|---|---|
| **Un dépôt privé d'un compte gratuit n'a ni [branche protégée](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches) ni [règles](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets)** | Avec `contents: write`, l'application pourrait écrire sur `main`. Seule notre politique locale l'empêche : écriture désactivée par défaut, avertissement clair |
| Beaucoup d'hébergeurs déploient automatiquement | Une fusion peut mettre en production. À déclarer avant d'activer l'écriture ; inconnu → correctif à télécharger |
| Une pull request peut déclencher un déploiement de prévisualisation | À vérifier avec chaque hébergeur courant |
| Verrou absent | Pas de correctif fiable : aider d'abord à en créer un, validé par le créateur |
| Secrets, base hébergée, connexion par un tiers | Variables factices ; service non simulable → parcours « non vérifiable » |
| [Modifier `.github/workflows`](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app) demande un droit à part | Ne jamais le demander |

## Droits

Lecture : `contents: read`, plus la lecture des métadonnées. Écriture, demandée seulement à l'étape 6 : `contents: write` et `pull_requests: write` (à confirmer par un essai réel). Jamais d'administration, de secrets ni de workflows.
La clé privée de l'application appartient au publicateur, pas au serveur web.

## À prouver au début du lot GitHub

1. Vraie GitHub App : sélection d'un dépôt, retrait, jeton expiré.
2. Même suite de contrat que GitLab, dont coupure et double publication. GitHub n'a pas d'option de push pour créer une pull request : branche et pull request sont **deux opérations**, donc un rapprochement est nécessaire.
3. Parcours complet sur une application générée par un assistant de code.
4. Trois applications réelles : combien se construisent sans aide ?
