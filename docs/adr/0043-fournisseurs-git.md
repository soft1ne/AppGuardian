# ADR-043 — Fournisseurs Git en lecture

Statut : **accepté** (abstraction et GitHub en lecture validés le 2 janvier 2027) ; réalisé en M1.

- Chez l'agent, une interface `Provider` : projet, commit d'une référence, droits du jeton, version, découverte paginée. Tout le reste est commun : liste locale, lecture Git, limites, erreurs, tar, analyse.
- Une connexion locale déclare `provider: gitlab` (défaut, donc compatible) ou `github`. L'agent ne joint que l'hôte de la connexion ; pour `github.com`, l'API est `api.github.com`, adresse fixée dans le code.
- Une seule suite de tests de contrat s'applique à chaque fournisseur.
- Découverte : elle ne liste que les dépôts couverts par la liste **locale**, page par page, en suivant seulement des numéros de page. Une adresse « page suivante » fournie par l'hôte n'est jamais suivie. Elle fait partie de `connection.verify` : 200 dépôts et 20 pages par motif au plus, coupure signalée. `repository.discover` reste réservé aux parcs plus grands.
- Le serveur ne connaît le fournisseur que comme une étiquette : aucune règle métier n'en dépend.
- GitHub : jeton à droits fins (`contents: read`), ou aucun jeton pour un dépôt public. Le jeton d'une GitHub App, renouvelé toutes les heures, viendra avec l'offre hébergée.

Preuves et cas à qualifier : [`docs/runbooks/github.md`](../runbooks/github.md).

Écriture : voir [l'étude sur les PR sans branche protégée](../revues/etude-pr-github-gratuit.md). Rien n'est développé.
