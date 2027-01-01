# ADR-023 — Précisions du protocole agent

Statut : **validation demandée**.

1. **Accusé d'annulation** : `fail` avec le code `CANCELLED`. Après une demande, le bail n'est plus prolongé et tout autre retour reçoit 409 `CANCELLATION_REQUESTED`.
2. **Temps** : start et heartbeat renvoient `server_time`. L'agent ne retient que des durées, comptées depuis l'envoi de sa requête, avec une marge de 10 s (ou un tiers d'un bail court).
3. **Reprises** : le serveur décide selon le code d'erreur. `retryable` peut seulement interdire une reprise, jamais l'imposer.
4. **Une seule attente longue par agent** : chacune occupe un thread PHP pendant 25 s au plus. 64 threads par défaut ; à surveiller au-delà d'une cinquantaine d'agents.
5. **Planificateur sans Redis** : Laravel consulte son cache avant chaque tâche. Il tourne avec `CACHE_STORE=array` ; les verrous PostgreSQL garantissent la correction, même avec deux planificateurs.
6. **Outbox** : `published_at` n'est posé que dans la transaction de l'effet. Un message perdu par Redis repart après 60 s.
7. **Rotation** : l'ancien jeton reste valable 120 s. Si l'agent meurt entre la réponse du serveur et l'écriture sur disque, il faut le réenregistrer.
8. **Chemins** : le schéma accepte `..` dans `project_key` ; l'agent le refuse localement (`TARGET_FORBIDDEN`).
9. **Expressions régulières** : les schémas se limitent à la syntaxe RE2, seule commune à Go, PHP et JavaScript.
