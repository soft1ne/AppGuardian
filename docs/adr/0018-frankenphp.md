# ADR-018 — Serveur HTTP de l'API : FrankenPHP en mode classique

Statut : accepté (le dossier laisse le choix entre FPM et un serveur HTTP durci).

Le contrat de déploiement attend une API HTTP sur `api:8080`. FrankenPHP fournit cela dans un seul processus, sans nginx supplémentaire.

Le **mode worker est interdit** : il garde l'application en mémoire entre requêtes, ce qui créerait un risque de contexte tenant résiduel.
En mode classique, chaque requête repart d'un état vierge.

Le long polling occupe un thread pendant 25 s au plus par agent. `max_threads` doit dépasser le nombre d'agents plus la charge UI.
L'extension `pdo_pgsql` est compilée depuis les sources PHP de l'image ; `libpq` vient de l'image PostgreSQL officielle épinglée.
