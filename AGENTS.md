# AGENTS.md — règles de travail sur Pereniq

Anciennement AppGuardian. Ce qui garde l'ancien nom et pourquoi : ADR-045.

Référentiel : `AppGuardian_Dossier_Conception_Technique.md`. Décisions : `docs/adr/`. Suivi : `docs/backlog.md`.

## Invariants non négociables (dossier, section 19)

1. Respecter les contrats versionnés (`contracts/`) ; aucune modification incompatible silencieuse.
2. Toute donnée client porte `organization_id` ; RLS et autorisations se testent sur un PostgreSQL réel, avec le rôle `guardian_app`.
3. Le serveur orchestre, l'agent applique des types connus. Jamais de shell distant.
4. PostgreSQL est la source de vérité ; Redis ne détient jamais un bail agent.
5. Chaque tentative est protégée par identité + jeton de bail + génération ; artefacts et effets sont idempotents.
6. Aucune exécution de dépôt ou d'image cliente hors des environnements explicitement dédiés et autorisés ; **aucun n'existe avant M3** (ADR-040). Aucun socket Docker privilégié.
7. Les scanners sont isolés, sans réseau ni secret ; refus si l'environnement de sécurité est insuffisant.
8. Offline réel, sans IA et sans service cloud obligatoire.
9. Une base périmée, une erreur ou une absence de preuve ne deviennent jamais un PASS.
10. Source, build, runtime et preuves déclarées/observées restent séparés.
11. Secrets et preuves brutes sensibles jamais divulgués ; moindre privilège.
12. Pas de production sans AC de sécurité, restauration, licences et spike d'isolation réussis.
13. Aucune fonctionnalité d'écriture, de déploiement ou de gateway avant sa phase et son approbation.

## Méthode

- Une phase à la fois, dans l'ordre du backlog. Ne rien anticiper hors de la phase en cours.
- Ordre de travail : contrat → migration → tests (positifs **et** négatifs) → code → documentation.
- Si une exigence bloque, ouvrir un ADR avec preuves. Ne jamais affaiblir une frontière de sécurité ni désactiver un test.
- Les données factices portent la mention `SYNTHETIC`. Aucun identifiant réel dans le dépôt.

## Règles de code qui protègent les invariants

- **Accès tenant** : uniquement dans `TenantContext::run($orgId, …)`, qui ouvre la transaction et pose `app.tenant_id` localement. Jamais de `set_config` ailleurs.
- **Nouvelle table tenant** : `organization_id` NN, `UNIQUE (organization_id, id)`, FK composites, RLS `ENABLE` + `FORCE`, droits explicites. `SchemaSecurityTest` échoue sinon.
- **Ordre des verrous** : pool → agent → job → attempt. Aucune transaction ouverte pendant le long polling.
- **Temps** : l'heure PostgreSQL (`clock_timestamp()`) décide des baux. L'agent utilise une échéance monotone locale.
- **Migrations** : rôle `guardian_migrator`. L'application n'a ni DDL, ni `TRUNCATE`, ni `BYPASSRLS`.
- **Nouveau type de mission** : schéma dans `contracts/schemas/jobs/`, enregistrement dans `JobTypeRegistry`, handler Go typé. Jamais de champ commande, script, URL de rappel ou chemin.
- **`diagnostic.ping`** : développement uniquement (ADR-020).
- Après un changement de contrat : `make contracts` ; la CI refuse un fichier généré non synchronisé.

## Commandes

`make doctor`, `make lint`, `make test`, `make test-contract`, `make test-e2e`, `make demo`. Détails dans `README.md`.
