# ADR-023 — Précisions du protocole agent

Statut : **accepté** le 1er janvier 2027.

1. **Accusé d'annulation** : `fail` avec le code `CANCELLED`. Après une demande, le bail n'est plus prolongé et tout autre retour reçoit 409 `CANCELLATION_REQUESTED`.
2. **Temps** : start et heartbeat renvoient `server_time`. L'agent ne retient que des durées, comptées depuis l'envoi de sa requête, avec une marge de 10 s (ou un tiers d'un bail court).
3. **Reprises** : le serveur décide selon le code d'erreur. `retryable` peut seulement interdire une reprise, jamais l'imposer.
4. **Attentes longues bornées par le serveur** : 1 par agent, 16 par organisation, 40 au total sur 64 threads. Sans place, la réponse 204 est immédiate et l'agent attend 5 à 7 s. Auparavant, un seul jeton pouvait bloquer toute l'installation.
5. **Planificateur sans Redis** : Laravel consulte son cache avant chaque tâche. Il tourne avec `CACHE_STORE=array` ; les verrous PostgreSQL garantissent la correction, même avec deux planificateurs.
6. **Outbox** : `published_at` n'est posé que dans la transaction de l'effet. Un message perdu par Redis repart après 60 s.
7. **Rotation** : l'ancien jeton reste valable 120 s. Si l'agent meurt entre la réponse du serveur et l'écriture sur disque, il faut le réenregistrer.
8. **Chemins** : le schéma accepte `..` dans `project_key` ; l'agent le refuse localement (`TARGET_FORBIDDEN`).
9. **Expressions régulières** : les schémas se limitent à la syntaxe RE2, seule commune à Go, PHP et JavaScript.
10. **Attribution non livrée** : si la connexion est coupée avant la réponse, le serveur rend la mission à la file. La tentative est comptée.
11. **Identité revérifiée sous verrou** : une identité révoquée pendant une requête ne peut plus agir. Des rotations simultanées ne laissent qu'un successeur.
12. **Limites** : l'agent applique le minimum entre la demande et sa configuration, au lieu de refuser (dossier, 5.5).
13. **Entrées de mission** : clé JSON répétée refusée ; toute chaîne des paramètres passe une liste blanche (ni URL, ni `%`, ni `..`, ni chemin absolu, ni espace).
