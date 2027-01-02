<?php

declare(strict_types=1);

use App\Infrastructure\Persistence\TenantTable;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    private const array MUTABLE = ['connections', 'resources', 'application_resources', 'scans', 'vulnerabilities', 'findings', 'organization_storage'];

    /** Preuves : jamais modifiées ni effacées par l'application (dossier 4.3). */
    private const array IMMUTABLE = ['snapshots', 'components', 'snapshot_components', 'sboms', 'scan_runs', 'finding_observations'];

    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE connections (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                zone_id uuid NOT NULL,
                pool_id uuid NOT NULL,
                name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
                type text NOT NULL CHECK (type IN ('gitlab')),
                base_url text NOT NULL CHECK (base_url ~ '^https://[a-z0-9.-]+(:[0-9]{1,5})?$'),
                -- Le secret reste chez l'agent : seul ce mode existe dans cette phase.
                mode text NOT NULL DEFAULT 'local' CHECK (mode = 'local'),
                status text NOT NULL DEFAULT 'unverified' CHECK (status IN ('unverified', 'verified', 'failed')),
                error_code text CHECK (error_code ~ '^[A-Z0-9_]{1,64}$'),
                verification jsonb CHECK (octet_length(verification::text) <= 262144),
                last_verified_at timestamptz,
                last_job_id uuid,
                created_by uuid REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, name),
                FOREIGN KEY (organization_id, zone_id) REFERENCES zones (organization_id, id),
                FOREIGN KEY (organization_id, pool_id) REFERENCES agent_pools (organization_id, id),
                FOREIGN KEY (organization_id, last_job_id) REFERENCES jobs (organization_id, id),
                CHECK (status <> 'verified' OR (verification IS NOT NULL AND last_verified_at IS NOT NULL))
            );
            CREATE TABLE resources (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                connection_id uuid NOT NULL,
                type text NOT NULL CHECK (type IN ('repository')),
                external_key text NOT NULL CHECK (external_key ~ '^[A-Za-z0-9._/-]{1,255}$'),
                display_name text NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 255),
                default_ref text NOT NULL CHECK (default_ref ~ '^refs/(heads|tags)/[A-Za-z0-9._/-]{1,200}$'),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, connection_id, type, external_key),
                FOREIGN KEY (organization_id, connection_id) REFERENCES connections (organization_id, id)
            );
            CREATE TABLE application_resources (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                resource_id uuid NOT NULL,
                role text NOT NULL DEFAULT 'other' CHECK (role IN ('frontend', 'backend', 'worker', 'db', 'other')),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, application_id, resource_id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id)
            );
            CREATE INDEX application_resources_resource ON application_resources (organization_id, resource_id);

            ALTER TABLE jobs ADD COLUMN resource_id uuid,
                -- Une mission liée à une connexion n'est confiée qu'à un agent qui annonce la détenir.
                ADD COLUMN required_capability text CHECK (required_capability ~ '^[a-z0-9._-]{1,64}$'),
                ADD FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id);

            CREATE TABLE snapshots (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                resource_id uuid NOT NULL,
                scope text NOT NULL CHECK (scope IN ('source')),
                immutable_ref text NOT NULL CHECK (immutable_ref ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
                platform text,
                content_hash text NOT NULL CHECK (content_hash ~ '^[0-9a-f]{64}$'),
                captured_at timestamptz NOT NULL,
                job_attempt_id uuid NOT NULL,
                coverage jsonb NOT NULL CHECK (jsonb_typeof(coverage) = 'object'),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE NULLS NOT DISTINCT (organization_id, resource_id, scope, immutable_ref, platform, content_hash),
                FOREIGN KEY (organization_id, resource_id) REFERENCES resources (organization_id, id),
                FOREIGN KEY (organization_id, job_attempt_id) REFERENCES job_attempts (organization_id, id)
            );
            CREATE INDEX snapshots_recent ON snapshots (organization_id, resource_id, captured_at DESC);
            CREATE TABLE components (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL REFERENCES organizations (id),
                type text NOT NULL CHECK (type IN ('library', 'platform')),
                ecosystem text NOT NULL CHECK (char_length(ecosystem) <= 32),
                name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 512),
                version text NOT NULL CHECK (char_length(version) BETWEEN 1 AND 256),
                purl text CHECK (char_length(purl) <= 1024),
                identity_hash text NOT NULL CHECK (identity_hash ~ '^[0-9a-f]{64}$'),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (identity_hash, organization_id)
            );
            CREATE TABLE snapshot_components (
                organization_id uuid NOT NULL,
                snapshot_id uuid NOT NULL,
                component_id uuid NOT NULL,
                locations jsonb NOT NULL CHECK (jsonb_typeof(locations) = 'array'),
                PRIMARY KEY (organization_id, snapshot_id, component_id),
                FOREIGN KEY (organization_id, snapshot_id) REFERENCES snapshots (organization_id, id),
                FOREIGN KEY (organization_id, component_id) REFERENCES components (organization_id, id)
            );

            CREATE TABLE scans (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                resource_id uuid NOT NULL,
                job_id uuid NOT NULL,
                requested_ref text NOT NULL CHECK (requested_ref ~ '^refs/(heads|tags)/[A-Za-z0-9._/-]{1,200}$'),
                profile text NOT NULL CHECK (profile IN ('source-standard-v1')),
                status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ingested', 'rejected', 'failed', 'aborted')),
                completeness text CHECK (completeness IN ('complete', 'partial', 'error')),
                error_code text CHECK (error_code ~ '^[A-Z0-9_]{1,64}$'),
                ingestion_failures smallint NOT NULL DEFAULT 0,
                job_attempt_id uuid,
                snapshot_id uuid,
                -- Intervalle d'observation, à l'heure du serveur : il ordonne les analyses, pas leur date de réception.
                started_at timestamptz,
                finished_at timestamptz,
                warnings jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(warnings) = 'array'),
                counts jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(counts) = 'object'),
                created_by uuid REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, job_id),
                FOREIGN KEY (organization_id, application_id, resource_id) REFERENCES application_resources (organization_id, application_id, resource_id),
                FOREIGN KEY (organization_id, job_id) REFERENCES jobs (organization_id, id),
                FOREIGN KEY (organization_id, job_id, job_attempt_id) REFERENCES job_attempts (organization_id, job_id, id),
                FOREIGN KEY (organization_id, snapshot_id) REFERENCES snapshots (organization_id, id),
                CHECK ((status = 'ingested') = (completeness IS NOT NULL)),
                CHECK (status <> 'ingested' OR (snapshot_id IS NOT NULL AND job_attempt_id IS NOT NULL AND started_at IS NOT NULL AND finished_at IS NOT NULL))
            );
            CREATE INDEX scans_page ON scans (organization_id, application_id, created_at DESC, id DESC);
            CREATE INDEX scans_latest ON scans (organization_id, application_id, resource_id, requested_ref, started_at DESC) WHERE status = 'ingested';
            CREATE INDEX scans_pending ON scans (organization_id) WHERE status = 'pending';
            CREATE TABLE sboms (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                snapshot_id uuid NOT NULL,
                artifact_id uuid NOT NULL,
                format text NOT NULL CHECK (format = 'cyclonedx-json'),
                spec_version text NOT NULL CHECK (char_length(spec_version) <= 16),
                generator_version text NOT NULL CHECK (char_length(generator_version) <= 64),
                sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, snapshot_id, sha256),
                FOREIGN KEY (organization_id, snapshot_id) REFERENCES snapshots (organization_id, id),
                FOREIGN KEY (organization_id, artifact_id) REFERENCES artifacts (organization_id, id)
            );
            CREATE TABLE scan_runs (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                scan_id uuid NOT NULL,
                snapshot_id uuid NOT NULL,
                job_attempt_id uuid NOT NULL,
                scanner text NOT NULL CHECK (scanner IN ('trivy', 'syft', 'gitleaks', 'eol')),
                scanner_version text NOT NULL CHECK (char_length(scanner_version) BETWEEN 1 AND 64),
                bundle_id text CHECK (char_length(bundle_id) <= 128),
                knowledge_at timestamptz,
                started_at timestamptz NOT NULL,
                completed_at timestamptz NOT NULL,
                status text NOT NULL CHECK (status IN ('complete', 'partial', 'error', 'unsupported')),
                coverage jsonb NOT NULL CHECK (jsonb_typeof(coverage) = 'object'),
                error_code text CHECK (error_code ~ '^[A-Z0-9_]{1,64}$'),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, job_attempt_id, scanner),
                FOREIGN KEY (organization_id, scan_id) REFERENCES scans (organization_id, id),
                FOREIGN KEY (organization_id, snapshot_id) REFERENCES snapshots (organization_id, id),
                FOREIGN KEY (organization_id, job_attempt_id) REFERENCES job_attempts (organization_id, id)
            );
            CREATE INDEX scan_runs_scan ON scan_runs (organization_id, scan_id);

            -- Propre à chaque organisation dans cette phase : ces textes viennent d'un agent, ils ne peuvent pas alimenter un catalogue partagé (ADR-028).
            CREATE TABLE vulnerabilities (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL REFERENCES organizations (id),
                advisory_id text NOT NULL CHECK (char_length(advisory_id) <= 256),
                aliases jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(aliases) = 'array'),
                severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
                title text CHECK (char_length(title) <= 256),
                knowledge_at timestamptz NOT NULL,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (advisory_id, organization_id)
            );
            CREATE TABLE findings (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                resource_id uuid NOT NULL,
                source_scope text NOT NULL CHECK (source_scope IN ('source')),
                source_ref text NOT NULL,
                class text NOT NULL CHECK (class IN ('cve', 'secret')),
                fingerprint text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
                rule_id text NOT NULL CHECK (char_length(rule_id) <= 256),
                vulnerability_id uuid,
                component_id uuid,
                location text NOT NULL CHECK (char_length(location) <= 1024),
                line integer,
                severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
                -- Une gravité inconnue est présentée avant « moyenne » : inconnue ne veut pas dire faible.
                severity_rank smallint NOT NULL GENERATED ALWAYS AS (CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'unknown' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) STORED,
                fixed_versions jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(fixed_versions) = 'array'),
                status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
                first_seen_at timestamptz NOT NULL,
                last_seen_at timestamptz NOT NULL,
                resolved_at timestamptz,
                -- Dernière preuve de présence : une absence n'est comparable qu'à conditions au moins égales.
                present_until timestamptz NOT NULL,
                present_scanner_version text NOT NULL,
                present_knowledge_at timestamptz,
                -- Dernière analyse prise en compte.
                latest_observation_id uuid,
                latest_state text NOT NULL DEFAULT 'present' CHECK (latest_state IN ('present', 'absent', 'unknown')),
                latest_reason text CHECK (latest_reason ~ '^[a-z_]{1,40}$'),
                latest_started_at timestamptz NOT NULL,
                latest_knowledge_at timestamptz,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (fingerprint, organization_id, application_id, resource_id, source_ref),
                FOREIGN KEY (organization_id, application_id, resource_id) REFERENCES application_resources (organization_id, application_id, resource_id),
                FOREIGN KEY (organization_id, vulnerability_id) REFERENCES vulnerabilities (organization_id, id),
                FOREIGN KEY (organization_id, component_id) REFERENCES components (organization_id, id),
                CHECK ((status = 'resolved') = (resolved_at IS NOT NULL)),
                -- Jamais résolu sans une absence constatée.
                CHECK (status = 'open' OR latest_state = 'absent'),
                CHECK ((class = 'cve') = (vulnerability_id IS NOT NULL AND component_id IS NOT NULL))
            );
            -- Tables remplies en masse : hors la clé visée par les clés étrangères, aucun index complet ne commence par l'organisation. Sinon, sur une
            -- table encore petite, PostgreSQL peut en choisir un autre pour contrôler ces clés et garder ce plan : la durée devient quadratique.
            CREATE INDEX findings_page ON findings (organization_id, severity_rank DESC, id DESC) WHERE severity_rank > 0;
            CREATE INDEX findings_application ON findings (application_id, organization_id, status, severity, last_seen_at);
            CREATE INDEX findings_component ON findings (component_id, organization_id) WHERE status = 'open';
            CREATE TABLE finding_observations (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                finding_id uuid NOT NULL,
                scan_run_id uuid NOT NULL,
                snapshot_id uuid NOT NULL,
                state text NOT NULL CHECK (state IN ('present', 'absent', 'unknown')),
                reason text CHECK (reason ~ '^[a-z_]{1,40}$'),
                severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'unknown')),
                fixed_versions jsonb NOT NULL DEFAULT '[]',
                observed_at timestamptz NOT NULL,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                UNIQUE (scan_run_id, organization_id, finding_id),
                FOREIGN KEY (organization_id, finding_id) REFERENCES findings (organization_id, id),
                FOREIGN KEY (organization_id, scan_run_id) REFERENCES scan_runs (organization_id, id),
                FOREIGN KEY (organization_id, snapshot_id) REFERENCES snapshots (organization_id, id),
                CHECK ((state = 'unknown') = (reason IS NOT NULL))
            );
            CREATE INDEX finding_observations_page ON finding_observations (finding_id, organization_id, observed_at DESC, id DESC);
            ALTER TABLE findings ADD FOREIGN KEY (organization_id, latest_observation_id) REFERENCES finding_observations (organization_id, id);

            -- Ligne créée au premier usage, sous contexte tenant : le rôle de migration ne voit aucune donnée client (RLS forcée).
            CREATE TABLE organization_storage (
                organization_id uuid PRIMARY KEY REFERENCES organizations (id),
                quota_bytes bigint NOT NULL CHECK (quota_bytes >= 0),
                used_bytes bigint NOT NULL DEFAULT 0 CHECK (used_bytes >= 0),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );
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
        DB::unprepared('ALTER TABLE jobs DROP COLUMN resource_id, DROP COLUMN required_capability; DROP TABLE '.implode(', ', [...self::MUTABLE, ...self::IMMUTABLE]).' CASCADE;');
    }
};
