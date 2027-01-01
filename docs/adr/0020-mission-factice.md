# ADR-020 — Mission factice `diagnostic.ping`

Statut : accepté.

La phase 2 demande un « fake handler local » pour prouver le protocole avant les scanners. Il ne doit jamais atteindre la production.

- Serveur : type actif seulement si `APP_ENV` vaut `local` ou `testing` **et** si `GUARDIAN_DEVELOPMENT_JOB_TYPES` est vrai. Le code est supprimé de l'image de production.
- Agent : handler compilé seulement avec l'étiquette Go `devhandlers`. HTTP sans TLS exige ce même binaire et une option explicite.
- Preuve : `deploy/scripts/check-prod-images.sh`, avec témoin positif sur l'image de démonstration.

Le schéma JSON reste dans les contrats embarqués ; seul, il ne permet aucune exécution. À retirer quand `repository.scan` le remplacera dans la démonstration.
