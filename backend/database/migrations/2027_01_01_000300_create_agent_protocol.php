<?php

declare(strict_types=1);

use App\Infrastructure\Persistence\TenantTable;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        DB::unprepared(<<<'SQL'
            CREATE TABLE agents (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                pool_id uuid NOT NULL,
                name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
                status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
                version text NOT NULL CHECK (char_length(version) <= 64),
                protocol_version integer NOT NULL CHECK (protocol_version >= 1),
                capabilities jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(capabilities) = 'array'),
                effective_capacity integer NOT NULL CHECK (effective_capacity BETWEEN 0 AND 64),
                last_seen_at timestamptz,
                revoked_at timestamptz,
                public_key text,
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now(),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, pool_id) REFERENCES agent_pools (organization_id, id),
                CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
            );
            CREATE INDEX agents_pool ON agents (organization_id, pool_id, last_seen_at);

            CREATE TABLE agent_credentials (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                agent_id uuid NOT NULL,
                token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
                expires_at timestamptz NOT NULL,
                revoked_at timestamptz,
                last_used_at timestamptz,
                created_at timestamptz NOT NULL DEFAULT now(),
                FOREIGN KEY (organization_id, agent_id) REFERENCES agents (organization_id, id)
            );
            CREATE INDEX agent_credentials_agent ON agent_credentials (organization_id, agent_id);

            CREATE TABLE enrollment_tokens (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                pool_id uuid NOT NULL,
                token_hash text NOT NULL UNIQUE CHECK (token_hash ~ '^[0-9a-f]{64}$'),
                name_hint text CHECK (char_length(name_hint) <= 100),
                expires_at timestamptz NOT NULL,
                used_at timestamptz,
                revoked_at timestamptz,
                created_by uuid REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, pool_id) REFERENCES agent_pools (organization_id, id),
                CHECK (expires_at <= created_at + interval '601 seconds')
            );

            CREATE TABLE jobs (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                pool_id uuid NOT NULL,
                application_id uuid,
                type text NOT NULL CHECK (type ~ '^[a-z]+\.[a-z]+$'),
                schema_version integer NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
                parameters jsonb NOT NULL CHECK (jsonb_typeof(parameters) = 'object' AND octet_length(parameters::text) <= 65536),
                payload_hash text NOT NULL CHECK (payload_hash ~ '^[0-9a-f]{64}$'),
                status text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'leased', 'running', 'retry_wait', 'succeeded', 'failed', 'cancelled')),
                priority smallint NOT NULL DEFAULT 0 CHECK (priority BETWEEN -100 AND 100),
                available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                timeout_seconds integer NOT NULL CHECK (timeout_seconds BETWEEN 1 AND 86400),
                max_attempts smallint NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 10),
                attempts_count smallint NOT NULL DEFAULT 0 CHECK (attempts_count BETWEEN 0 AND max_attempts),
                current_attempt_id uuid,
                lease_generation bigint NOT NULL DEFAULT 0 CHECK (lease_generation >= 0),
                idempotency_key text CHECK (char_length(idempotency_key) <= 200),
                cancellation_requested_at timestamptz,
                created_by uuid REFERENCES users (id),
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                completed_at timestamptz,
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, pool_id) REFERENCES agent_pools (organization_id, id),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                CHECK ((status IN ('succeeded', 'failed', 'cancelled')) = (completed_at IS NOT NULL)),
                CHECK (status NOT IN ('leased', 'running') OR current_attempt_id IS NOT NULL)
            );
            CREATE UNIQUE INDEX jobs_idempotency ON jobs (organization_id, idempotency_key) WHERE idempotency_key IS NOT NULL;
            CREATE INDEX jobs_claim ON jobs (organization_id, pool_id, status, available_at, priority, created_at);
            CREATE INDEX jobs_page ON jobs (organization_id, created_at DESC, id DESC);

            CREATE TABLE job_attempts (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                job_id uuid NOT NULL,
                agent_id uuid NOT NULL,
                generation bigint NOT NULL CHECK (generation >= 1),
                lease_token_hash text NOT NULL CHECK (lease_token_hash ~ '^[0-9a-f]{64}$'),
                status text NOT NULL DEFAULT 'leased'
                    CHECK (status IN ('leased', 'running', 'succeeded', 'failed', 'expired', 'cancelled')),
                phase text CHECK (phase ~ '^[a-z_]{1,40}$'),
                progress smallint CHECK (progress BETWEEN 0 AND 100),
                claimed_at timestamptz NOT NULL,
                started_at timestamptz,
                lease_expires_at timestamptz NOT NULL,
                hard_deadline_at timestamptz NOT NULL,
                last_heartbeat_at timestamptz,
                finished_at timestamptz,
                result jsonb CHECK (octet_length(result::text) <= 1048576),
                result_hash text CHECK (result_hash ~ '^[0-9a-f]{64}$'),
                error_code text CHECK (error_code ~ '^[A-Z0-9_]{1,64}$'),
                error_detail text CHECK (char_length(error_detail) <= 500),
                UNIQUE (organization_id, job_id, generation),
                UNIQUE (organization_id, job_id, id),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, job_id) REFERENCES jobs (organization_id, id),
                FOREIGN KEY (organization_id, agent_id) REFERENCES agents (organization_id, id),
                CHECK (lease_expires_at <= hard_deadline_at),
                CHECK ((status IN ('leased', 'running')) = (finished_at IS NULL)),
                CHECK ((status = 'succeeded') = (result_hash IS NOT NULL))
            );
            -- Au plus une tentative active par mission, quelle que soit la logique applicative.
            CREATE UNIQUE INDEX job_attempts_single_active ON job_attempts (organization_id, job_id) WHERE status IN ('leased', 'running');
            CREATE INDEX job_attempts_expiry ON job_attempts (organization_id, status, lease_expires_at);
            CREATE INDEX job_attempts_agent ON job_attempts (organization_id, agent_id, status);
            ALTER TABLE jobs ADD CONSTRAINT jobs_current_attempt
                FOREIGN KEY (organization_id, id, current_attempt_id) REFERENCES job_attempts (organization_id, job_id, id);

            CREATE TABLE artifacts (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                job_attempt_id uuid NOT NULL,
                artifact_key text NOT NULL CHECK (artifact_key ~ '^[a-z0-9][a-z0-9._-]{0,63}$'),
                kind text NOT NULL DEFAULT 'agent_output' CHECK (char_length(kind) <= 64),
                object_key text NOT NULL UNIQUE,
                size_bytes bigint NOT NULL CHECK (size_bytes > 0),
                sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
                media_type text NOT NULL,
                state text NOT NULL DEFAULT 'staged' CHECK (state IN ('staged', 'ready', 'rejected', 'expired')),
                classification text NOT NULL DEFAULT 'confidential',
                expires_at timestamptz,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                UNIQUE (organization_id, id),
                FOREIGN KEY (organization_id, job_attempt_id) REFERENCES job_attempts (organization_id, id),
                CHECK (object_key LIKE 'org/' || organization_id || '/%')
            );
            CREATE UNIQUE INDEX artifacts_ready_key ON artifacts (organization_id, job_attempt_id, artifact_key) WHERE state = 'ready';
            CREATE INDEX artifacts_purge ON artifacts (organization_id, state, expires_at);

            CREATE TABLE outbox_events (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL REFERENCES organizations (id),
                event_type text NOT NULL CHECK (char_length(event_type) <= 100),
                payload jsonb NOT NULL CHECK (octet_length(payload::text) <= 65536),
                available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                published_at timestamptz,
                attempt_count integer NOT NULL DEFAULT 0,
                created_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );
            CREATE INDEX outbox_pending ON outbox_events (organization_id, available_at) WHERE published_at IS NULL;

            -- Machine d'états (dossier 6.1) imposée en base : un défaut applicatif ne peut pas la contourner.
            CREATE FUNCTION guardian_job_transition() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF OLD.status IN ('succeeded', 'failed', 'cancelled') THEN
                    RAISE EXCEPTION 'mission terminale immuable' USING ERRCODE = 'check_violation';
                END IF;
                IF NEW.status <> OLD.status AND NOT (OLD.status, NEW.status) IN (
                    ('pending', 'leased'), ('pending', 'cancelled'),
                    ('leased', 'running'), ('leased', 'retry_wait'), ('leased', 'failed'), ('leased', 'cancelled'),
                    ('running', 'succeeded'), ('running', 'retry_wait'), ('running', 'failed'), ('running', 'cancelled'),
                    ('retry_wait', 'pending'), ('retry_wait', 'cancelled')) THEN
                    RAISE EXCEPTION 'transition de mission interdite : % vers %', OLD.status, NEW.status USING ERRCODE = 'check_violation';
                END IF;
                IF NEW.lease_generation <> OLD.lease_generation + (CASE WHEN OLD.status = 'pending' AND NEW.status = 'leased' THEN 1 ELSE 0 END) THEN
                    RAISE EXCEPTION 'génération de bail incohérente' USING ERRCODE = 'check_violation';
                END IF;
                IF (NEW.organization_id, NEW.id, NEW.pool_id, NEW.type, NEW.payload_hash, NEW.parameters)
                    IS DISTINCT FROM (OLD.organization_id, OLD.id, OLD.pool_id, OLD.type, OLD.payload_hash, OLD.parameters) THEN
                    RAISE EXCEPTION 'contenu de mission immuable' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER jobs_transition BEFORE UPDATE ON jobs FOR EACH ROW EXECUTE FUNCTION guardian_job_transition();

            CREATE FUNCTION guardian_attempt_transition() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF OLD.status NOT IN ('leased', 'running') THEN
                    RAISE EXCEPTION 'tentative terminale immuable' USING ERRCODE = 'check_violation';
                END IF;
                IF (OLD.status = 'running' AND NEW.status = 'leased') OR (OLD.status = 'leased' AND NEW.status = 'succeeded') THEN
                    RAISE EXCEPTION 'transition de tentative interdite : % vers %', OLD.status, NEW.status USING ERRCODE = 'check_violation';
                END IF;
                IF (NEW.organization_id, NEW.id, NEW.job_id, NEW.agent_id, NEW.generation, NEW.lease_token_hash)
                    IS DISTINCT FROM (OLD.organization_id, OLD.id, OLD.job_id, OLD.agent_id, OLD.generation, OLD.lease_token_hash)
                    OR NEW.hard_deadline_at > OLD.hard_deadline_at THEN
                    RAISE EXCEPTION 'identité ou échéance dure de tentative immuable' USING ERRCODE = 'check_violation';
                END IF;
                RETURN NEW;
            END $$;
            CREATE TRIGGER job_attempts_transition BEFORE UPDATE ON job_attempts FOR EACH ROW EXECUTE FUNCTION guardian_attempt_transition();
            SQL);

        foreach (['agents', 'agent_credentials', 'enrollment_tokens', 'jobs', 'job_attempts', 'artifacts', 'outbox_events'] as $table) {
            TenantTable::protect($table, ['SELECT', 'INSERT', 'UPDATE']);
        }
        DB::unprepared(<<<'SQL'
            -- Résolution par preuve de possession du jeton, hors contexte tenant uniquement (ADR-021).
            CREATE POLICY agent_credentials_possession ON agent_credentials FOR SELECT
                USING (token_hash = guardian_lookup('app.credential_hash'));
            CREATE POLICY enrollment_tokens_possession ON enrollment_tokens FOR SELECT
                USING (token_hash = guardian_lookup('app.credential_hash'));
            SQL);
    }

    public function down(): void
    {
        DB::unprepared(<<<'SQL'
            ALTER TABLE jobs DROP CONSTRAINT jobs_current_attempt;
            DROP TABLE outbox_events, artifacts, job_attempts, jobs, enrollment_tokens, agent_credentials, agents CASCADE;
            DROP FUNCTION guardian_job_transition(), guardian_attempt_transition();
            SQL);
    }
};
