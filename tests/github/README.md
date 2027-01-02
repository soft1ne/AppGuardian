# Qualification sur de vrais dépôts GitHub

Le simulateur ne prouve rien sur GitHub lui-même. Cette qualification crée une branche et une demande de modification dans des dépôts **jetables**, jamais dans un dépôt utilisé.

**État : écrite, pas encore exécutée pour l'écriture. Obligatoire pour la validation finale du MVP (réserve R-1).** Le même essai de publication a réussi sur un vrai GitLab (`tests/gitlab/README.md`). La lecture de dépôts publics GitHub a été qualifiée en M1.

## Ce qu'il faut préparer

1. Deux dépôts jetables, un **public** et un **privé**, sans Actions, sans hébergement ni déploiement relié. Y déposer sur `main` le contenu de `tests/fixtures/correction-npm-composer`.
2. Les deux GitHub Apps de `docs/exploitation/github-app.md`, installées sur ces **seuls** dépôts.
3. Protéger `main` du dépôt public : *Settings*, *Branches*, *Require a pull request before merging*. Sur le privé, essayer aussi : le refus de GitHub en offre gratuite fait partie du résultat.
4. Relever les identifiants d'App et d'installation : ce ne sont pas des secrets. Les clés privées restent dans des fichiers `0600`, sur la machine de l'essai.

**Ne jamais coller une clé ou un jeton** dans une conversation, un ticket ou un rapport. Les journaux de l'essai n'affichent ni jeton, ni nom de dépôt.

## Lancer

Depuis une machine qui joint `github.com` et `api.github.com` directement, sans mandataire. Une fois par dépôt :

```bash
cd agent && PUBLISH_PROVIDER=github PUBLISH_HOST=github.com PUBLISH_REPOSITORY=compte/depot PUBLISH_APP_ID=111111 PUBLISH_INSTALLATION_ID=222222 PUBLISH_CREDENTIAL_FILE=/chemin/cle.pem go test -count=1 -tags publish -run TestRealPublication -v ./internal/publish
```

Sur le dépôt privé non protégé, la première exécution doit **refuser**. Ajouter ensuite `PUBLISH_ALLOW_UNPROTECTED=1` pour essayer le double accord.

## Résultats attendus

| Essai | Public, `main` protégée | Privé, sans protection possible |
|---|---|---|
| Dépôt absent de la liste locale | Refus | Refus |
| Publication sans accord | Demande ouverte | Refus |
| Publication avec accord local | sans objet | Demande ouverte |
| `main` après publication | Inchangée | Inchangée |
| Seconde exécution de la même mission | Rien de réécrit | Rien de réécrit |
| Brouillon | Oui | Selon l'offre : sinon, demande ordinaire |

À vérifier aussi à la main, et à noter :

- Avec la clé de l'App **de lecture**, l'essai échoue : GitHub refuse un droit d'écriture que l'App n'a pas.
- Un workflow `pull_request_target` ajouté sur `main` fait refuser la publication.
- Un dépôt retiré de l'installation devient aussitôt inaccessible.

## Après

Fermer les demandes, supprimer les branches `appguardian/…`, désinstaller les Apps, supprimer leurs clés et les dépôts.

## Résultats

| Date | Offre | Dépôt | `main` protégée | Résultat |
|---|---|---|---|---|
| — | — | — | — | À faire |
