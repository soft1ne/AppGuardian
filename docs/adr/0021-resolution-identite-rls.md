# ADR-021 — Résolution d'identité sous RLS

Statut : **validation demandée** (touche l'isolation des tenants).

## Problème
Avant de connaître le tenant, il faut lire une ligne protégée : les appartenances d'un utilisateur, ou l'agent correspondant à un jeton.
Sans tenant, la RLS ne renvoie rien. Un rôle `BYPASSRLS` ou une table non protégée affaiblirait l'invariant 2.

## Décision
- Des politiques `SELECT` étroites s'appliquent uniquement quand aucun tenant n'est posé : `*_self` (lignes de l'utilisateur courant) et `*_possession` (ligne dont l'empreinte est celle du jeton présenté).
- `TenantContext` est le seul point d'accès. Il pose les variables localement à la transaction et les remplace par le tenant dès qu'il est résolu.
- Les tâches globales énumèrent `tenant_registry` (identifiant et statut seulement), alimentée par trigger, puis traitent chaque tenant dans son contexte.

## Limite assumée
La RLS protège des oublis de filtre, pas d'un attaquant exécutant du SQL arbitraire comme `guardian_app` : il pourrait poser lui-même la variable. C'est une défense supplémentaire, comme le prévoit l'ADR-006.

Preuves : `SchemaSecurityTest`, `TenantIsolationTest`.
