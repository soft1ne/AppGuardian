<?php

declare(strict_types=1);

use App\Infrastructure\Persistence\TenantTable;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/** Lot M1 : artefacts importés, déploiements, expositions, fins de support, plan de maintenance, alertes (ADR-029, 033, 034). */
return new class extends Migration
{
    private const array MUTABLE = ['machine_tokens', 'evidence_imports', 'evaluations', 'snapshot_vulnerabilities', 'exposures', 'support_statuses', 'maintenance_actions', 'notification_events', 'notification_channels', 'notification_deliveries', 'application_watch'];

    private const array IMMUTABLE = ['deployments', 'deployment_resources'];

    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            -- Commune à l'installation. L'application la lit ; seul le rôle de migration importe (ADR-033).
            CREATE TABLE bundles (
                bundle_id text PRIMARY KEY CHECK (bundle_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'),
                sequence bigint NOT NULL UNIQUE CHECK (sequence >= 1),
                manifest_sha256 text NOT NULL UNIQUE CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
                signing_key_id text NOT NULL CHECK (char_length(signing_key_id) BETWEEN 1 AND 128),
                issued_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL CHECK (expires_at > issued_at),
                catalogue jsonb NOT NULL CHECK (jsonb_typeof(catalogue) = 'object'),
                catalogue_updated_at timestamptz NOT NULL,
                active boolean NOT NULL DEFAULT false,
                imported_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );
            CREATE UNIQUE INDEX bundles_single_active ON bundles (active) WHERE active;
            REVOKE ALL ON bundles FROM PUBLIC;
            GRANT SELECT ON bundles TO guardian_app;

            ALTER TABLE agents ADD COLUMN knowledge_bundle_id text CHECK (char_length(knowledge_bundle_id) <= 128),
                ADD COLUMN knowledge_at timestamptz;

            CREATE TABLE machine_tokens (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                pool_id uuid NOT NULL,
                name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
                token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
                abilities jsonb NOT NULL CHECK (jsonb_typeof(abilities) = 'array' AND abilities <@ '["sbom.write", "deployment.write"]' AND abilities <> '[]'),
                expires_at timestamptz NOT NULL,
                revoked_at timestamptz,
                last_used_at timestamptz,
                created_by uuid REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                FOREIGN KEY (organization_id, pool_id) REFERENCES agent_pools (organization_id, id),
                CHECK (expires_at <= created_at + interval '366 days')
            );
            CREATE INDEX machine_tokens_page ON machine_tokens (organization_id, created_at DESC, id DESC);
            ALTER TABLE audit_logs DROP CONSTRAINT audit_logs_actor_type_check, ADD CONSTRAINT audit_logs_actor_type_check CHECK (actor_type IN ('user', 'agent', 'system', 'machine'));

            -- Une image importée appartient à une seule application : le jeton d'une autre ne peut pas l'alimenter.
            ALTER TABLE resources ALTER COLUMN connection_id DROP NOT NULL,
                ADD COLUMN application_id uuid, ADD COLUMN pool_id uuid,
                DROP CONSTRAINT resources_type_check, ADD CONSTRAINT resources_type_check CHECK (type IN ('repository', 'image')),
                ADD CONSTRAINT resources_owner CHECK (CASE type WHEN 'repository' THEN connection_id IS NOT NULL AND application_id IS NULL AND pool_id IS NULL
                    ELSE connection_id IS NULL AND application_id IS NOT NULL AND pool_id IS NOT NULL END),
                ADD FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                ADD FOREIGN KEY (organization_id, pool_id) REFERENCES agent_pools (organization_id, id);
            ALTER TABLE resources DROP CONSTRAINT resources_external_key_check, ADD CONSTRAINT resources_external_key_check CHECK (external_key ~ '^[A-Za-z0-9._/:-]{1,255}$');
            CREATE UNIQUE INDEX resources_image ON resources (organization_id, application_id, external_key) WHERE type = 'image';

            CREATE TABLE evidence_imports (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                resource_id uuid NOT NULL,
                machine_token_id uuid NOT NULL,
                digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
                commit text CHECK (commit ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
                pipeline text CHECK (char_length(pipeline) <= 200),
                sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
                size_bytes bigint NOT NULL CHECK (size_bytes > 0),
                status text NOT NULL DEFAULT 'receiving' CHECK (status IN ('receiving', 'received', 'accepted', 'rejected')),
                error_code text CHECK (error_code ~ '^[A-Z0-9_]{1,64}$'),
                generator text CHECK (char_length(generator) <= 130),
                spec_version text CHECK (char_length(spec_version) <= 16),
                subject_verified boolean NOT NULL DEFAULT false,
                snapshot_id uuid,
                received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id),
                FOREIGN KEY (organization_id, machine_token_id) REFERENCES machine_tokens (organization_id, id),
                CHECK ((status = 'rejected') = (error_code IS NOT NULL)),
                CHECK (status IN ('receiving', 'rejected') OR snapshot_id IS NOT NULL)
            );
            CREATE UNIQUE INDEX evidence_imports_once ON evidence_imports (organization_id, resource_id, digest, sha256) WHERE status <> 'receiving';
            CREATE INDEX evidence_imports_page ON evidence_imports (organization_id, application_id, received_at DESC, id DESC);

            ALTER TABLE artifacts ALTER COLUMN job_attempt_id DROP NOT NULL, ADD COLUMN import_id uuid,
                ADD FOREIGN KEY (organization_id, import_id) REFERENCES evidence_imports (organization_id, id),
                ADD CONSTRAINT artifacts_origin CHECK (num_nonnulls(job_attempt_id, import_id) = 1);
            CREATE UNIQUE INDEX artifacts_import ON artifacts (organization_id, import_id) WHERE import_id IS NOT NULL;

            ALTER TABLE snapshots ALTER COLUMN job_attempt_id DROP NOT NULL, ADD COLUMN import_id uuid,
                DROP CONSTRAINT snapshots_scope_check, ADD CONSTRAINT snapshots_scope_check CHECK (scope IN ('source', 'artifact')),
                ADD FOREIGN KEY (organization_id, import_id) REFERENCES evidence_imports (organization_id, id),
                ADD CONSTRAINT snapshots_origin CHECK (CASE scope WHEN 'source' THEN job_attempt_id IS NOT NULL AND import_id IS NULL ELSE job_attempt_id IS NULL AND import_id IS NOT NULL END);
            CREATE INDEX snapshots_reference ON snapshots (organization_id, scope, immutable_ref);
            ALTER TABLE evidence_imports ADD FOREIGN KEY (organization_id, snapshot_id) REFERENCES snapshots (organization_id, id);
            ALTER TABLE sboms DROP CONSTRAINT sboms_generator_version_check, ADD CONSTRAINT sboms_generator_version_check CHECK (char_length(generator_version) <= 130);

            -- Rapprochement d'une SBOM avec une base de vulnérabilités, à une date donnée.
            CREATE TABLE evaluations (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                snapshot_id uuid NOT NULL,
                job_id uuid NOT NULL,
                origin text NOT NULL CHECK (origin IN ('scan', 'recalculation')),
                status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ingested', 'rejected', 'failed', 'aborted')),
                completeness text CHECK (completeness IN ('complete', 'partial', 'error')),
                error_code text CHECK (error_code ~ '^[A-Z0-9_]{1,64}$'),
                scanner_version text CHECK (char_length(scanner_version) <= 64),
                bundle_id text CHECK (char_length(bundle_id) <= 128),
                knowledge_at timestamptz,
                -- { écosystème : { state, packages, not_evaluated, reasons } }
                ecosystems jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(ecosystems) = 'object'),
                limits jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(limits) = 'array'),
                ingestion_failures smallint NOT NULL DEFAULT 0,
                started_at timestamptz,
                finished_at timestamptz,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, job_id),
                FOREIGN KEY (organization_id, snapshot_id) REFERENCES snapshots (organization_id, id),
                FOREIGN KEY (organization_id, job_id) REFERENCES jobs (organization_id, id),
                CHECK ((status = 'ingested') = (completeness IS NOT NULL)),
                CHECK (status <> 'ingested' OR (started_at IS NOT NULL AND finished_at IS NOT NULL AND scanner_version IS NOT NULL))
            );
            CREATE INDEX evaluations_latest ON evaluations (organization_id, snapshot_id, knowledge_at DESC, started_at DESC) WHERE status = 'ingested';
            CREATE INDEX evaluations_pending ON evaluations (organization_id) WHERE status = 'pending';

            ALTER TABLE scan_runs ALTER COLUMN scan_id DROP NOT NULL, ADD COLUMN evaluation_id uuid,
                ADD FOREIGN KEY (organization_id, evaluation_id) REFERENCES evaluations (organization_id, id),
                ADD CONSTRAINT scan_runs_origin CHECK (num_nonnulls(scan_id, evaluation_id) = 1);

            CREATE TABLE snapshot_vulnerabilities (
                organization_id uuid NOT NULL,
                snapshot_id uuid NOT NULL,
                vulnerability_id uuid NOT NULL,
                component_id uuid NOT NULL,
                severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
                fixed_versions jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(fixed_versions) = 'array'),
                first_evaluation_id uuid NOT NULL,
                last_evaluation_id uuid NOT NULL,
                -- Avis retiré : constaté par une évaluation complète et au moins aussi récente, jamais par une perte de couverture.
                withdrawn_at timestamptz,
                PRIMARY KEY (snapshot_id, organization_id, vulnerability_id, component_id),
                FOREIGN KEY (organization_id, snapshot_id) REFERENCES snapshots (organization_id, id),
                FOREIGN KEY (organization_id, vulnerability_id) REFERENCES vulnerabilities (organization_id, id),
                FOREIGN KEY (organization_id, component_id) REFERENCES components (organization_id, id),
                FOREIGN KEY (organization_id, first_evaluation_id) REFERENCES evaluations (organization_id, id),
                FOREIGN KEY (organization_id, last_evaluation_id) REFERENCES evaluations (organization_id, id)
            );

            CREATE TABLE deployments (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                environment_id uuid NOT NULL,
                -- « observed » n'a aucun producteur : la base le refuse (AC-21).
                evidence text NOT NULL CHECK (evidence IN ('declared', 'ci_attested')),
                version text CHECK (char_length(version) BETWEEN 1 AND 100),
                user_id uuid REFERENCES users (id),
                machine_token_id uuid,
                deployed_at timestamptz NOT NULL,
                recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                FOREIGN KEY (organization_id, environment_id) REFERENCES environments (organization_id, id),
                FOREIGN KEY (organization_id, machine_token_id) REFERENCES machine_tokens (organization_id, id),
                CHECK ((evidence = 'declared') = (user_id IS NOT NULL) AND (evidence = 'ci_attested') = (machine_token_id IS NOT NULL)),
                CHECK (deployed_at <= recorded_at + interval '5 minutes')
            );
            CREATE INDEX deployments_page ON deployments (organization_id, application_id, deployed_at DESC, id DESC);
            CREATE TABLE deployment_resources (
                organization_id uuid NOT NULL,
                deployment_id uuid NOT NULL,
                component text NOT NULL CHECK (component ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
                subject text NOT NULL CHECK (subject IN ('image', 'commit', 'removed')),
                image text CHECK (char_length(image) <= 255),
                reference text CHECK (reference ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
                PRIMARY KEY (organization_id, deployment_id, component),
                FOREIGN KEY (organization_id, deployment_id) REFERENCES deployments (organization_id, id),
                CHECK ((subject = 'image') = (image IS NOT NULL) AND (subject = 'removed') = (reference IS NULL))
            );
            CREATE INDEX deployment_resources_reference ON deployment_resources (organization_id, subject, reference);

            CREATE TABLE exposures (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                environment_id uuid NOT NULL,
                component text NOT NULL,
                vulnerability_id uuid NOT NULL,
                ecosystem text NOT NULL,
                package text NOT NULL CHECK (char_length(package) <= 512),
                versions jsonb NOT NULL CHECK (jsonb_typeof(versions) = 'array'),
                severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
                severity_rank smallint GENERATED ALWAYS AS (CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'unknown' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) STORED,
                fixed_versions jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(fixed_versions) = 'array'),
                status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
                -- Pourquoi une exposition non revue reste ouverte.
                reason text CHECK (reason ~ '^[a-z_]{1,40}$'),
                -- Versions où le problème a été vu : le même artefact, décrit autrement, ne peut pas le faire disparaître.
                present_references jsonb NOT NULL CHECK (jsonb_typeof(present_references) = 'array'),
                present_scanner_version text NOT NULL,
                present_knowledge_at timestamptz,
                first_seen_at timestamptz NOT NULL,
                last_seen_at timestamptz NOT NULL,
                closed_at timestamptz,
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                FOREIGN KEY (organization_id, environment_id) REFERENCES environments (organization_id, id),
                FOREIGN KEY (organization_id, vulnerability_id) REFERENCES vulnerabilities (organization_id, id),
                CHECK ((status = 'closed') = (closed_at IS NOT NULL)),
                CHECK (status = 'open' OR reason IS NULL)
            );
            CREATE UNIQUE INDEX exposures_key ON exposures (environment_id, component, vulnerability_id, ecosystem, package, organization_id);
            CREATE INDEX exposures_page ON exposures (organization_id, application_id, severity_rank DESC, id DESC);

            CREATE TABLE support_statuses (
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                product text NOT NULL CHECK (char_length(product) <= 64),
                label text NOT NULL CHECK (char_length(label) <= 100),
                version text NOT NULL CHECK (char_length(version) <= 256),
                cycle text CHECK (char_length(cycle) <= 64),
                state text NOT NULL CHECK (state IN ('ended', 'ending', 'supported', 'unknown')),
                eol_at date,
                estimated boolean NOT NULL DEFAULT false,
                reason text CHECK (reason ~ '^[a-z_]{1,40}$'),
                latest text CHECK (char_length(latest) <= 64),
                places jsonb NOT NULL CHECK (jsonb_typeof(places) = 'array'),
                bundle_id text REFERENCES bundles (bundle_id),
                catalogue_updated_at timestamptz,
                evaluated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                PRIMARY KEY (organization_id, application_id, product, version),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                CHECK ((state = 'unknown') = (reason IS NOT NULL)),
                CHECK (state = 'unknown' OR (eol_at IS NOT NULL AND bundle_id IS NOT NULL AND catalogue_updated_at IS NOT NULL))
            );

            CREATE TABLE maintenance_actions (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                -- Identité stable : une même action garde son identifiant tant que le problème existe. M2 s'y rattachera.
                action_key text NOT NULL CHECK (char_length(action_key) <= 700),
                kind text NOT NULL CHECK (kind IN ('upgrade_package', 'upgrade_system', 'upgrade_runtime', 'redeploy', 'replace_secret', 'provide_evidence', 'restore_watch')),
                horizon text NOT NULL CHECK (horizon IN ('now', 'soon', 'later')),
                priority smallint NOT NULL CHECK (priority BETWEEN 0 AND 100),
                severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
                eligibility text NOT NULL CHECK (eligibility IN ('eligible', 'no_fix_known', 'system_package', 'runtime_change', 'deployment_required', 'human_only', 'ecosystem_unsupported', 'source_unknown')),
                vulnerabilities integer NOT NULL DEFAULT 0 CHECK (vulnerabilities >= 0),
                due_at date,
                rules jsonb NOT NULL CHECK (jsonb_typeof(rules) = 'array'),
                target jsonb CHECK (jsonb_typeof(target) = 'object'),
                places jsonb NOT NULL CHECK (jsonb_typeof(places) = 'array'),
                limits jsonb NOT NULL CHECK (jsonb_typeof(limits) = 'array'),
                status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'done')),
                first_seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                completed_at timestamptz,
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                CHECK ((status = 'done') = (completed_at IS NOT NULL))
            );
            CREATE UNIQUE INDEX maintenance_actions_open ON maintenance_actions (organization_id, application_id, action_key) WHERE status = 'open';
            CREATE INDEX maintenance_actions_done ON maintenance_actions (organization_id, application_id, completed_at DESC) WHERE status = 'done';

            CREATE TABLE application_watch (
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                baseline_at timestamptz,
                planned_at timestamptz,
                -- Demande de recalcul du plan : posée par chaque preuve nouvelle, effacée par le calcul.
                dirty_at timestamptz,
                PRIMARY KEY (organization_id, application_id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id)
            );

            CREATE TABLE notification_events (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL REFERENCES organizations (id),
                application_id uuid,
                kind text NOT NULL CHECK (kind IN ('vulnerability', 'vulnerability_summary', 'support_ending', 'support_ended', 'watch')),
                dedup_key text NOT NULL CHECK (char_length(dedup_key) <= 700),
                severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
                subject text NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 300),
                data jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(data) = 'object' AND octet_length(data::text) <= 8192),
                -- Faux pour un élément déjà annoncé par une synthèse : il sert seulement à ne pas l'annoncer deux fois.
                announced boolean NOT NULL,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                acknowledged_at timestamptz,
                acknowledged_by uuid REFERENCES users (id),
                closed_at timestamptz,
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id)
            );
            -- Au plus une alerte ouverte par sujet, quelle que soit la logique applicative.
            CREATE UNIQUE INDEX notification_events_open ON notification_events (organization_id, dedup_key) WHERE closed_at IS NULL;
            CREATE INDEX notification_events_page ON notification_events (organization_id, created_at DESC, id DESC) WHERE announced;
            CREATE TABLE notification_channels (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                user_id uuid NOT NULL,
                type text NOT NULL DEFAULT 'email' CHECK (type = 'email'),
                enabled boolean NOT NULL,
                minimum_severity text NOT NULL CHECK (minimum_severity IN ('critical', 'high', 'medium', 'low')),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, user_id, type),
                FOREIGN KEY (organization_id, user_id) REFERENCES memberships (organization_id, user_id) ON DELETE CASCADE
            );
            CREATE TABLE notification_deliveries (
                organization_id uuid NOT NULL,
                event_id uuid NOT NULL,
                channel_id uuid NOT NULL,
                status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
                attempts smallint NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 10),
                available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                sent_at timestamptz,
                PRIMARY KEY (organization_id, event_id, channel_id),
                FOREIGN KEY (organization_id, event_id) REFERENCES notification_events (organization_id, id),
                FOREIGN KEY (organization_id, channel_id) REFERENCES notification_channels (organization_id, id) ON DELETE CASCADE
            );
            CREATE INDEX notification_deliveries_due ON notification_deliveries (organization_id, available_at) WHERE status = 'pending';
            SQL);
        foreach (self::MUTABLE as $table) {
            TenantTable::protect($table, $table === 'support_statuses' ? ['SELECT', 'INSERT', 'UPDATE', 'DELETE'] : ['SELECT', 'INSERT', 'UPDATE']);
        }
        foreach (self::IMMUTABLE as $table) {
            TenantTable::protect($table, ['SELECT', 'INSERT']);
        }
        DB::unprepared("CREATE POLICY machine_tokens_possession ON machine_tokens FOR SELECT USING (token_hash = guardian_lookup('app.credential_hash'))");
    }

    /** Sur une base contenant des imports, le retour en arrière échoue au lieu de perdre des preuves. */
    public function down(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE scan_runs DROP COLUMN evaluation_id, ALTER COLUMN scan_id SET NOT NULL;
            ALTER TABLE snapshots DROP COLUMN import_id, ALTER COLUMN job_attempt_id SET NOT NULL, DROP CONSTRAINT snapshots_scope_check, ADD CONSTRAINT snapshots_scope_check CHECK (scope IN ('source'));
            DROP INDEX snapshots_reference;
            ALTER TABLE artifacts DROP COLUMN import_id, ALTER COLUMN job_attempt_id SET NOT NULL;
            SQL);
        DB::unprepared('DROP TABLE '.implode(', ', [...self::MUTABLE, ...self::IMMUTABLE]).' CASCADE; DROP TABLE bundles;');
        DB::unprepared(<<<'SQL'
            ALTER TABLE sboms DROP CONSTRAINT sboms_generator_version_check, ADD CONSTRAINT sboms_generator_version_check CHECK (char_length(generator_version) <= 64);
            ALTER TABLE resources DROP COLUMN application_id, DROP COLUMN pool_id, ALTER COLUMN connection_id SET NOT NULL,
                DROP CONSTRAINT resources_type_check, ADD CONSTRAINT resources_type_check CHECK (type IN ('repository')),
                DROP CONSTRAINT resources_external_key_check, ADD CONSTRAINT resources_external_key_check CHECK (external_key ~ '^[A-Za-z0-9._/-]{1,255}$');
            ALTER TABLE agents DROP COLUMN knowledge_bundle_id, DROP COLUMN knowledge_at;
            ALTER TABLE audit_logs DROP CONSTRAINT audit_logs_actor_type_check, ADD CONSTRAINT audit_logs_actor_type_check CHECK (actor_type IN ('user', 'agent', 'system'));
            SQL);
    }
};
