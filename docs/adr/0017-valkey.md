# ADR-017 — Valkey comme serveur compatible Redis

Statut : **proposé, validation demandée**.

Redis ≥ 8 est distribué sous RSALv2/SSPLv1/AGPLv3, contraignant pour une offre On-Premise redistribuée. Valkey 9 (BSD-3-Clause) parle le même
protocole. Horizon, le cache et la limitation de débit sont testés dessus.

**Preuve** : `HorizonValkeyTest` lance un vrai Horizon sur Valkey 9 (traitement, tâches différées, trois essais puis échec, relance manuelle,
métriques, arrêt propre). La documentation de Laravel ne nomme pas Valkey : cette compatibilité est prouvée par nos tests, pas garantie par l'éditeur.
Horizon n'accepte pas le mode Cluster. Ses clés portent désormais le préfixe de l'installation.

Le client est Predis (PHP pur) plutôt que l'extension `phpredis` : aucune compilation tierce dans l'image. Si la charge pilote (AC-22) montre un
coût mesurable, l'extension pourra être ajoutée sans changement de code.

Rappel de l'invariant 4 : aucun bail ni état de mission n'est dans Valkey.
