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
            CREATE TABLE zones (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL REFERENCES organizations (id),
                name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
                trust_level text NOT NULL DEFAULT 'standard' CHECK (trust_level IN ('low', 'standard', 'high')),
                network_mode text NOT NULL CHECK (network_mode IN ('connected', 'restricted', 'airgap')),
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, name)
            );
            CREATE TABLE agent_pools (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                zone_id uuid NOT NULL,
                name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
                enabled boolean NOT NULL DEFAULT true,
                allowed_job_types jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(allowed_job_types) = 'array'),
                max_concurrency integer NOT NULL DEFAULT 10 CHECK (max_concurrency BETWEEN 1 AND 100),
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, zone_id, name),
                FOREIGN KEY (organization_id, zone_id) REFERENCES zones (organization_id, id)
            );
            CREATE TABLE applications (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL REFERENCES organizations (id),
                slug text NOT NULL CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
                name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
                criticality text NOT NULL CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
                exposure text NOT NULL DEFAULT 'unknown' CHECK (exposure IN ('public', 'internal', 'unknown')),
                owner_user_id uuid,
                version integer NOT NULL DEFAULT 1 CHECK (version >= 1),
                archived_at timestamptz,
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, slug),
                FOREIGN KEY (organization_id, owner_user_id) REFERENCES memberships (organization_id, user_id)
                    ON DELETE SET NULL (owner_user_id)
            );
            CREATE INDEX applications_page ON applications (organization_id, created_at DESC, id DESC);
            CREATE TABLE environments (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL,
                application_id uuid NOT NULL,
                zone_id uuid NOT NULL,
                slug text NOT NULL CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
                kind text NOT NULL CHECK (kind IN ('dev', 'int', 'staging', 'preprod', 'prod', 'other')),
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now(),
                UNIQUE (organization_id, id),
                UNIQUE (organization_id, application_id, slug),
                FOREIGN KEY (organization_id, application_id) REFERENCES applications (organization_id, id),
                FOREIGN KEY (organization_id, zone_id) REFERENCES zones (organization_id, id)
            );
            CREATE TABLE audit_logs (
                id uuid PRIMARY KEY,
                organization_id uuid NOT NULL REFERENCES organizations (id),
                actor_type text NOT NULL CHECK (actor_type IN ('user', 'agent', 'system')),
                actor_id uuid,
                action text NOT NULL CHECK (char_length(action) <= 100),
                resource_type text NOT NULL CHECK (char_length(resource_type) <= 64),
                resource_id uuid,
                outcome text NOT NULL CHECK (outcome IN ('success', 'denied', 'failure')),
                request_id uuid,
                metadata jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(metadata) = 'object' AND octet_length(metadata::text) <= 8192),
                occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );
            CREATE INDEX audit_logs_page ON audit_logs (organization_id, occurred_at DESC, id DESC);
            CREATE TABLE idempotency_records (
                organization_id uuid NOT NULL REFERENCES organizations (id),
                actor_scope text NOT NULL CHECK (char_length(actor_scope) <= 100),
                endpoint text NOT NULL CHECK (char_length(endpoint) <= 200),
                key uuid NOT NULL,
                request_hash text NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
                response_status smallint,
                response_ref uuid,
                expires_at timestamptz NOT NULL,
                PRIMARY KEY (organization_id, actor_scope, endpoint, key)
            );
            SQL);
        TenantTable::protect('zones', ['SELECT', 'INSERT', 'UPDATE']);
        // UPDATE est aussi requis par SELECT … FOR UPDATE au moment du claim.
        TenantTable::protect('agent_pools', ['SELECT', 'INSERT', 'UPDATE']);
        TenantTable::protect('applications', ['SELECT', 'INSERT', 'UPDATE']);
        TenantTable::protect('environments', ['SELECT', 'INSERT', 'UPDATE']);
        TenantTable::protect('audit_logs', ['SELECT', 'INSERT']);
        TenantTable::protect('idempotency_records', ['SELECT', 'INSERT', 'UPDATE', 'DELETE']);
    }

    public function down(): void
    {
        DB::unprepared('DROP TABLE idempotency_records, audit_logs, environments, applications, agent_pools, zones CASCADE;');
    }
};
