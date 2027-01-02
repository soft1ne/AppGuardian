# ADR-022 — Écarts au modèle de données et à l'API du dossier

Statut : **accepté** le 1er janvier 2027.

| Écart | Raison |
|---|---|
| `applications.version` et `If-Match` ; absence d'en-tête → 428 | Évite les écrasements silencieux |
| `job_attempts.phase`, `progress`, `result`, `result_hash` ; résultat limité à 1 Mio | Nécessaires au heartbeat et au reçu idempotent ; le volumineux passe en artefact |
| `artifacts.artifact_key` et état `staged` avant `ready` | Rejeu d'un envoi sans doublon, publication après vérification |
| `enrollment_tokens.revoked_at` et route de révocation | AC-03 exige le refus d'un jeton révoqué, sans que le dossier prévoie comment |
| `jobs` sans ressource liée | `resources` arrive en phase 3 |
| Aucune table `machine_tokens` | Phase 6 |
| Clés Valkey préfixées par installation, pas par organisation | Elles ne contiennent que des identifiants, jamais de données client |
| Heartbeat sans `bundle_version` ; `active_attempts` reçu mais inutilisé | Aucun bundle avant la phase 5 ; le bail suffit à décider |
| `/overview` sans filtres | Aucune donnée à filtrer avant les analyses |
| Validation des corps par le contrat OpenAPI, sans FormRequest | Une seule définition pour la documentation, le serveur et les clients |
| Audit des connexions en journal applicatif | `audit_logs` appartient à un tenant, inconnu lors d'une connexion |
| Membres gérés en ligne de commande | Le dossier ne définit aucune route de gestion des membres |
| Tous les rôles lisent les missions | La matrice RBAC ne le précise pas ; les missions ne contiennent aucun secret |
