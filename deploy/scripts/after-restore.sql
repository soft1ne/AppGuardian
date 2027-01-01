-- À exécuter par guardian_bootstrap juste après une restauration, AVANT d'ouvrir l'accès réseau.
-- Une sauvegarde ressuscite ce qui a été révoqué depuis : agents, jetons, sessions. On ne peut pas savoir lesquels : tout est invalidé.
-- Les comptes désactivés depuis la sauvegarde doivent l'être de nouveau (guardian:disable-user).
\set ON_ERROR_STOP on
BEGIN;
DELETE FROM sessions;
UPDATE enrollment_tokens SET revoked_at = clock_timestamp() WHERE used_at IS NULL AND revoked_at IS NULL;
UPDATE agent_credentials SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
-- Les baux d'avant la perte sont échus ou le seront : aucun ancien agent ne peut plus les utiliser. Le balayage rend les missions à la file.
INSERT INTO audit_logs (id, organization_id, actor_type, action, resource_type, resource_id, outcome)
    SELECT gen_random_uuid(), id, 'system', 'installation.restored', 'organization', id, 'success' FROM organizations;
COMMIT;
