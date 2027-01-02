# Lire un dépôt GitHub

Lecture seule. Pour proposer des corrections, un composant séparé et un autre accès : `corrections.md` et `../exploitation/github-app.md`.

1. Page Connexions : choisir « GitHub », garder `https://github.com`.
2. Dépôt **privé** : créer un *fine-grained token* limité aux dépôts voulus, avec le seul droit *Contents : Read-only*. Le placer dans le fichier indiqué, sur l'agent.
3. Dépôt **public** : aucun jeton n'est nécessaire, retirer la partie `credentials`. GitHub limite alors les lectures à 60 par heure et par adresse IP.
4. Copier le bloc affiché dans `agent.yaml`, y lister les dépôts (`compte/projet`, ou `compte/**`), redémarrer l'agent, puis « Vérifier ».

L'hôte de l'agent doit joindre `github.com` et `api.github.com`. Aucune autre adresse n'est contactée.

GitHub ne dit pas ce qu'un jeton à droits fins permet : l'interface affiche alors « droits inconnus ». C'est une limite de GitHub, pas une garantie.

## Qualifier sur de vrais dépôts

```bash
cd agent && GITHUB_REPOSITORY=compte/projet GITHUB_TOKEN_FILE=/chemin/jeton go test -tags github -run RealGitHub -v ./internal/source
```

`GITHUB_REFS=refs/heads/x,refs/tags/y` ajoute des références. Sans `GITHUB_TOKEN_FILE`, l'essai se fait comme pour un dépôt public.

| Cas | État au 2 janvier 2027 |
|---|---|
| Dépôt public : projet, branches, commit, lecture Git, erreurs | **Essayé sur github.com** (`soft1ne/AppGuardian`), à travers le mandataire de l'environnement de développement, qui ajoute sa propre identité aux appels d'API |
| Lecture par identifiant stable, découverte de la liste | Essayé sur un hôte imité seulement : ce mandataire interdit ces adresses |
| Étiquettes | Essayé sur un hôte imité : le dépôt n'en a pas |
| Dépôt privé, jeton à droits fins, jeton classique | Essayé sur un hôte imité. **À qualifier** |
| Offres Free, Pro, Team, Enterprise ; GitHub Enterprise Server | **À qualifier** |

La lecture ne dépend pas de l'offre ; la protection des branches, si. Elle ne compte qu'à partir de l'écriture, en M2 (`docs/revues/etude-pr-github-gratuit.md`).
