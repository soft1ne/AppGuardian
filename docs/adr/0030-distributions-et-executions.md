# ADR-030 — Compter séparément les attributions et les exécutions

Statut : **accepté** (principe validé avec la phase 3). Précise l'ADR-023.

## Problème
Une attribution perdue en route (connexion coupée avant la réponse, agent arrêté avant `start`) consommait l'un des trois essais. Trois coupures réseau
suffisaient à faire échouer une mission jamais exécutée.

## Décision
| Compteur | Augmente | Limite | Au-delà |
|---|---|---|---|
| Attributions = `lease_generation` | À chaque bail accordé | `max_deliveries`, 10 | Mission échouée, `DELIVERY_EXHAUSTED` |
| Exécutions = `attempts_count` | Au premier `start` accepté de la tentative | `max_attempts`, 3 | Mission échouée, code de la dernière erreur |

- La génération du bail sert de compteur : un trigger garantit déjà qu'elle augmente de un à chaque bail. Aucun second compteur à synchroniser.
- Les deux limites s'appliquent ensemble. Une mission ne tourne donc jamais sans fin, même si aucun agent ne la démarre.
- L'attente entre deux essais suit le nombre d'attributions.
- Jeton, génération et refus des retours tardifs ne changent pas.

Preuves : `LeaseProtocolTest::test_undelivered_claims_never_consume_an_execution_and_are_bounded`, `test_only_started_attempts_count_as_executions`.
