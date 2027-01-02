-- À exécuter par guardian_bootstrap juste après une restauration, AVANT d'ouvrir l'accès réseau.
-- Une sauvegarde ressuscite ce qui a été révoqué depuis : agents, jetons, sessions, comptes fermés, anciens mots de passe, droits retirés.
-- On ne peut pas savoir lesquels : tout est fermé, et les agents sont refusés jusqu'à la fin du contrôle. Ensuite, dans l'ordre :
--   guardian:recover-admin <propriétaire>                  un par organisation
--   guardian:disable-user <e-mail> --undo --new-password   autres comptes légitimes, un par un
--   guardian:restore-complete                              contrôle, puis réouverture aux agents
\set ON_ERROR_STOP on
BEGIN;
INSERT INTO installation_state (mode) VALUES ('restored') ON CONFLICT (singleton) DO UPDATE SET mode = 'restored', changed_at = clock_timestamp();
DELETE FROM sessions;
UPDATE users SET status = 'disabled', updated_at = clock_timestamp();
UPDATE enrollment_tokens SET revoked_at = clock_timestamp() WHERE used_at IS NULL AND revoked_at IS NULL;
UPDATE agent_credentials SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
UPDATE machine_tokens SET revoked_at = clock_timestamp() WHERE revoked_at IS NULL;
-- Les baux d'avant la perte sont échus ou le seront : aucun ancien agent ne peut plus les utiliser. Le balayage rend les missions à la file.
-- Le compteur de stockage est recalculé sur les artefacts réellement connus de la base restaurée.
UPDATE organization_storage s SET used_bytes = (SELECT coalesce(sum(a.size_bytes), 0) FROM artifacts a WHERE a.organization_id = s.organization_id AND a.state <> 'expired');
INSERT INTO audit_logs (id, organization_id, actor_type, action, resource_type, resource_id, outcome)
    SELECT gen_random_uuid(), id, 'system', 'installation.restored', 'organization', id, 'success' FROM organizations;
COMMIT;
