<?php

declare(strict_types=1);

use App\Infrastructure\Persistence\TenantTable;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/** Lot M2 : corrections, révisions, approbations, publications, politique et exceptions (ADR-036 et 037). */
return new class extends Migration
{
    private const array MUTABLE = ['remediation_control', 'publication_settings', 'policy_exceptions', 'remediations', 'remediation_revisions', 'external_actions'];

    private const array IMMUTABLE = ['remediation_policies', 'remediation_approvals'];

    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE installation_state ADD COLUMN remediation_stopped_at timestamptz, ADD COLUMN remediation_stop_reason text CHECK (char_length(remediation_stop_reason) BETWEEN 1 AND 500),
                ADD CHECK ((remediation_stopped_at IS NULL) = (remediation_stop_reason IS NULL));
            GRANT UPDATE (remediation_stopped_at, remediation_stop_reason) ON installation_state TO guardian_app;

            CREATE TABLE remediation_control (
                organization_id uuid PRIMARY KEY REFERENCES organizations (id),
                stopped boolean NOT NULL,
                reason text NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
                user_id uuid REFERENCES users (id),
                changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );

            CREATE TABLE remediation_policies (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL REFERENCES organizations (id),
                version integer NOT NULL CHECK (version >= 1),
                rules jsonb NOT NULL CHECK (jsonb_typeof(rules) = 'object'),
                user_id uuid REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, version)
            );

            CREATE TABLE publication_settings (
                organization_id uuid NOT NULL,
                resource_id uuid NOT NULL,
                mode text NOT NULL CHECK (mode IN ('download', 'draft')),
                opening_effect text NOT NULL CHECK (opening_effect IN ('none', 'deploys', 'unknown')),
                pool_id uuid,
                unprotected_accepted_at timestamptz,
                unprotected_accepted_by uuid REFERENCES users (id),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                PRIMARY KEY (organization_id, resource_id),
                FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id),
                FOREIGN KEY (organization_id, pool_id) REFERENCES agent_pools (organization_id, id),
                CHECK (mode = 'download' OR (pool_id IS NOT NULL AND opening_effect = 'none')),
                CHECK ((unprotected_accepted_at IS NULL) = (unprotected_accepted_by IS NULL))
            );

            CREATE TABLE policy_exceptions (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL REFERENCES organizations (id),
                rule text NOT NULL CHECK (rule IN ('recent_version', 'introduced_vulnerability', 'install_script')),
                ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'composer')),
                package text NOT NULL CHECK (char_length(package) <= 256),
                version text NOT NULL CHECK (char_length(version) <= 64),
                reason text NOT NULL CHECK (char_length(reason) BETWEEN 10 AND 500),
                status text NOT NULL DEFAULT 'requested' CHECK (status IN ('requested', 'approved', 'rejected', 'revoked')),
                requested_by uuid NOT NULL REFERENCES users (id),
                decided_by uuid REFERENCES users (id),
                revoked_by uuid REFERENCES users (id),
                comment text CHECK (char_length(comment) <= 500),
                decided_at timestamptz,
                expires_at timestamptz NOT NULL,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                -- AC-17 : la base elle-même refuse qu'une personne s'accorde une exception.
                CHECK (decided_by IS NULL OR decided_by <> requested_by),
                CHECK ((status = 'requested') = (decided_by IS NULL) AND (decided_by IS NULL) = (decided_at IS NULL)),
                CHECK ((status = 'revoked') = (revoked_by IS NOT NULL)),
                CHECK (expires_at <= created_at + interval '31 days')
            );
            CREATE INDEX policy_exceptions_page ON policy_exceptions (organization_id, created_at DESC, id DESC);

            CREATE TABLE remediations (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                action_id uuid NOT NULL,
                resource_id uuid NOT NULL,
                ecosystem text NOT NULL CHECK (ecosystem IN ('npm', 'composer')),
                package text NOT NULL CHECK (char_length(package) <= 256),
                -- Constat d'origine : versions et preuves telles qu'elles étaient. Jamais réécrit.
                from_versions jsonb NOT NULL CHECK (jsonb_typeof(from_versions) = 'array'),
                provenance jsonb NOT NULL CHECK (jsonb_typeof(provenance) = 'object'),
                to_version text NOT NULL CHECK (char_length(to_version) <= 64),
                major boolean,
                status text NOT NULL CHECK (status IN ('preparing', 'verifying', 'verified', 'approved', 'publishing', 'published', 'merged', 'deployed', 'blocked', 'rejected', 'stale', 'closed', 'cancelled')),
                reason text CHECK (reason ~ '^[a-z0-9_]{1,64}$'),
                reason_subject text CHECK (char_length(reason_subject) <= 300),
                revision integer NOT NULL DEFAULT 1 CHECK (revision BETWEEN 1 AND 1000),
                -- Ce que l'hôte Git montre, relu par une mission en lecture.
                branch text CHECK (char_length(branch) <= 120),
                branch_commit text CHECK (branch_commit ~ '^[0-9a-f]{40}$'),
                request_number integer CHECK (request_number >= 1),
                request_state text CHECK (request_state IN ('open', 'merged', 'closed')),
                merge_commit text CHECK (merge_commit ~ '^[0-9a-f]{40}$'),
                merged_at timestamptz,
                observe_job_id uuid,
                next_observe_at timestamptz,
                created_by uuid REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                FOREIGN KEY (organization_id, action_id) REFERENCES maintenance_actions (organization_id, id),
                FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id),
                FOREIGN KEY (organization_id, observe_job_id) REFERENCES jobs (organization_id, id),
                CHECK (status NOT IN ('published', 'merged', 'deployed', 'closed') OR request_number IS NOT NULL),
                CHECK (status NOT IN ('merged', 'deployed') OR request_state = 'merged')
            );
            -- Une seule correction en cours par paquet et par dépôt, même avec deux demandes simultanées.
            CREATE UNIQUE INDEX remediations_active ON remediations (organization_id, resource_id, ecosystem, package)
                WHERE status IN ('preparing', 'verifying', 'verified', 'approved', 'publishing', 'published');
            CREATE INDEX remediations_page ON remediations (organization_id, application_id, created_at DESC, id DESC);
            CREATE INDEX remediations_action ON remediations (organization_id, action_id, created_at DESC);

            CREATE TABLE remediation_revisions (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                remediation_id uuid NOT NULL,
                number integer NOT NULL CHECK (number BETWEEN 1 AND 1000),
                connection_id uuid NOT NULL,
                project_key text NOT NULL,
                target_ref text NOT NULL,
                base_commit text NOT NULL CHECK (base_commit ~ '^[0-9a-f]{40}$'),
                policy_version integer NOT NULL CHECK (policy_version >= 0),
                exceptions jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(exceptions) = 'array'),
                resolve_job_id uuid NOT NULL,
                verify_job_id uuid,
                change_set_artifact_id uuid,
                patch_artifact_id uuid,
                content_digest text CHECK (content_digest ~ '^[0-9a-f]{64}$'),
                files jsonb CHECK (jsonb_typeof(files) = 'array'),
                changes jsonb CHECK (jsonb_typeof(changes) = 'object'),
                verdict text CHECK (verdict IN ('verified', 'refused', 'unknown')),
                checks jsonb CHECK (jsonb_typeof(checks) = 'array'),
                risks jsonb CHECK (jsonb_typeof(risks) = 'array'),
                analysis jsonb CHECK (jsonb_typeof(analysis) = 'object'),
                vulnerabilities jsonb CHECK (jsonb_typeof(vulnerabilities) = 'object'),
                repository jsonb CHECK (jsonb_typeof(repository) = 'object'),
                context_digest text CHECK (context_digest ~ '^[0-9a-f]{64}$'),
                created_by uuid REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                judged_at timestamptz,
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, remediation_id, number),
                FOREIGN KEY (organization_id, remediation_id) REFERENCES remediations (organization_id, id),
                FOREIGN KEY (organization_id, connection_id) REFERENCES connections (organization_id, id),
                FOREIGN KEY (organization_id, resolve_job_id) REFERENCES jobs (organization_id, id),
                FOREIGN KEY (organization_id, verify_job_id) REFERENCES jobs (organization_id, id),
                FOREIGN KEY (organization_id, change_set_artifact_id) REFERENCES artifacts (organization_id, id),
                FOREIGN KEY (organization_id, patch_artifact_id) REFERENCES artifacts (organization_id, id),
                CHECK (num_nulls(verdict, checks, risks, analysis, repository, context_digest, judged_at) IN (0, 7)),
                CHECK (verdict IS NULL OR num_nulls(verify_job_id, change_set_artifact_id, patch_artifact_id, content_digest, files, changes) = 0)
            );
            CREATE UNIQUE INDEX remediation_revisions_resolve ON remediation_revisions (organization_id, resolve_job_id);
            CREATE UNIQUE INDEX remediation_revisions_verify ON remediation_revisions (organization_id, verify_job_id);
            -- Une révision jugée ne change plus : c'est sur elle que porte l'approbation.
            CREATE FUNCTION guardian_freeze_revision() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    IF OLD.verdict IS NOT NULL THEN RAISE EXCEPTION 'révision déjà jugée'; END IF;
                    RETURN NEW;
                END $$;
            CREATE TRIGGER remediation_revisions_frozen BEFORE UPDATE ON remediation_revisions FOR EACH ROW EXECUTE FUNCTION guardian_freeze_revision();

            CREATE TABLE remediation_approvals (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                remediation_id uuid NOT NULL,
                revision integer NOT NULL,
                context_digest text NOT NULL CHECK (context_digest ~ '^[0-9a-f]{64}$'),
                decision text NOT NULL CHECK (decision IN ('approved', 'rejected')),
                user_id uuid NOT NULL REFERENCES users (id),
                role text NOT NULL,
                comment text CHECK (char_length(comment) <= 500),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, remediation_id, revision) REFERENCES remediation_revisions (organization_id, remediation_id, number)
            );
            CREATE INDEX remediation_approvals_latest ON remediation_approvals (organization_id, remediation_id, created_at DESC);

            -- Toute écriture demandée à l'extérieur, avec l'approbation exacte qui l'autorise.
            CREATE TABLE external_actions (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                remediation_id uuid NOT NULL,
                revision integer NOT NULL,
                approval_id uuid NOT NULL,
                context_digest text NOT NULL,
                job_id uuid NOT NULL,
                -- uncertain : la mission est finie, l'hôte Git n'a pas encore été relu.
                status text NOT NULL DEFAULT 'requested' CHECK (status IN ('requested', 'uncertain', 'confirmed', 'not_written')),
                receipt jsonb CHECK (jsonb_typeof(receipt) = 'object'),
                error_code text CHECK (error_code ~ '^[A-Z0-9_]{1,64}$'),
                created_by uuid REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, job_id),
                FOREIGN KEY (organization_id, remediation_id, revision) REFERENCES remediation_revisions (organization_id, remediation_id, number),
                FOREIGN KEY (organization_id, approval_id) REFERENCES remediation_approvals (organization_id, id),
                FOREIGN KEY (organization_id, job_id) REFERENCES jobs (organization_id, id)
            );
            CREATE UNIQUE INDEX external_actions_open ON external_actions (organization_id, remediation_id) WHERE status IN ('requested', 'uncertain');
            SQL);
        foreach (self::MUTABLE as $table) {
            TenantTable::protect($table, ['SELECT', 'INSERT', 'UPDATE']);
        }
        foreach (self::IMMUTABLE as $table) {
            TenantTable::protect($table, ['SELECT', 'INSERT']);
        }
    }

    public function down(): void
    {
        DB::unprepared('DROP TABLE external_actions, remediation_approvals, remediation_revisions, remediations, policy_exceptions, publication_settings, remediation_policies, remediation_control; DROP FUNCTION guardian_freeze_revision();
            ALTER TABLE installation_state DROP COLUMN remediation_stopped_at, DROP COLUMN remediation_stop_reason');
    }
};
