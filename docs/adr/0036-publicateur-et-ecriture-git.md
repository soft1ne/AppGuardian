# ADR-036 — Publicateur et écriture Git

Statut : **accepté dans son principe** le 2 janvier 2027, réalisé en M2.

## Quatre opérations, quatre missions ou actes distincts

| Opération | Qui | Droit Git |
|---|---|---|
| Préparer `remediation.resolve` | Agent et résolveur | Lecture |
| Vérifier `remediation.verify` | Agent et lanceur de scanners, à partir du commit relu | Lecture |
| Approuver | Une personne, sur le serveur | Aucun |
| Publier `change.publish` | **`guardian-publisher`**, programme, compte, pool et jeton séparés | Écriture limitée |

`change.observe`, en lecture, constate ensuite ce que l'hôte Git montre. Le serveur ne croit « publié » que l'observation.

## Ce que le publicateur sait faire

Lire la cible ; créer une référence **nouvelle** `refs/heads/appguardian/…` ; ouvrir une demande de modification en brouillon. Déplacer ou supprimer une référence, fusionner, déployer, régler un dépôt : **ces appels n'existent pas dans son code**.

Il décide seul, avec sa configuration locale : dépôts nommés un par un, branche cible de chacun, fichiers limités aux manifestes et verrous npm et Composer. Il recalcule l'empreinte approuvée et refait le contrôle de périmètre de l'ADR-035. Un serveur compromis ne peut donc pas lui faire publier autre chose qu'un changement de version.

Juste avant l'écriture, il redemande au serveur si le bail tient : l'arrêt d'urgence et l'annulation agissent jusqu'à cet instant.

## Conditions pour publier, sinon correctif à télécharger

1. Un administrateur a activé la publication pour **ce** dépôt (désactivée par défaut).
2. L'effet de l'ouverture est déclaré « aucun déploiement ». Inconnu vaut refus. Un workflow GitHub `pull_request_target` détecté vaut refus.
3. La branche cible est protégée, constaté chez l'hôte. Sinon, double accord explicite : réglage du dépôt daté et signé d'une personne, et configuration locale du publicateur.
4. Approbation valide, non échue, portant sur l'empreinte exacte.
5. La base n'a pas bougé et la branche n'existe pas.

## Coupures

Auteur, date et message du commit viennent de l'approbation : rejouer produit le même commit. Si la branche existe avec ce commit, rien n'est réécrit ; avec un autre, refus. Après toute publication, réussie ou non, une observation rapproche l'état réel.

## GitHub App

Droits : `contents: write`, `pull_requests: write`, `metadata: read`. Jamais `workflows`, `administration` ni `deployments`. Le jeton d'installation, d'une heure au plus, est demandé pour un seul dépôt. Guide : `docs/exploitation/github-app.md`.
