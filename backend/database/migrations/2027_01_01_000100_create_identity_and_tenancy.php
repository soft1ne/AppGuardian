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
            -- Contexte transaction-local. Absent ou vide : NULL, donc aucune ligne visible.
            CREATE FUNCTION guardian_tenant() RETURNS uuid LANGUAGE sql STABLE PARALLEL SAFE
                AS $$ SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid $$;
            -- Preuves de résolution d'identité, valides uniquement hors contexte tenant (ADR-021).
            CREATE FUNCTION guardian_lookup(setting text) RETURNS text LANGUAGE sql STABLE PARALLEL SAFE
                AS $$ SELECT CASE WHEN guardian_tenant() IS NULL THEN NULLIF(current_setting(setting, true), '') END $$;

            CREATE TABLE organizations (
                id uuid PRIMARY KEY,
                slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'),
                name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
                status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
                data_policy jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(data_policy) = 'object'),
                timezone text NOT NULL DEFAULT 'UTC' CHECK (char_length(timezone) <= 64),
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now()
            );

            CREATE TABLE users (
                id uuid PRIMARY KEY,
                email text NOT NULL UNIQUE CHECK (email = lower(btrim(email)) AND char_length(email) <= 254),
                password_hash text NOT NULL,
                status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
                last_login_at timestamptz,
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now()
            );
            REVOKE ALL ON users FROM PUBLIC;
            GRANT SELECT, INSERT, UPDATE ON users TO guardian_app;

            CREATE TABLE memberships (
                organization_id uuid NOT NULL REFERENCES organizations (id),
                user_id uuid NOT NULL REFERENCES users (id),
                role text NOT NULL CHECK (role IN ('owner', 'admin', 'security', 'maintainer', 'viewer')),
                created_at timestamptz NOT NULL DEFAULT now(),
                updated_at timestamptz NOT NULL DEFAULT now(),
                PRIMARY KEY (organization_id, user_id)
            );
            CREATE INDEX memberships_user ON memberships (user_id);

            CREATE TABLE sessions (
                id text PRIMARY KEY,
                user_id uuid REFERENCES users (id),
                ip_address text,
                user_agent text,
                payload text NOT NULL,
                last_activity integer NOT NULL
            );
            CREATE INDEX sessions_activity ON sessions (last_activity);
            REVOKE ALL ON sessions FROM PUBLIC;
            GRANT SELECT, INSERT, UPDATE, DELETE ON sessions TO guardian_app;

            -- Table de contrôle minimale pour les tâches globales : identifiant et statut, rien d'autre.
            -- Alimentée par trigger ; l'application ne peut que la lire.
            CREATE TABLE tenant_registry (
                organization_id uuid PRIMARY KEY REFERENCES organizations (id),
                status text NOT NULL
            );
            REVOKE ALL ON tenant_registry FROM PUBLIC;
            GRANT SELECT ON tenant_registry TO guardian_app;
            CREATE FUNCTION guardian_sync_registry() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
            BEGIN
                INSERT INTO tenant_registry VALUES (NEW.id, NEW.status)
                ON CONFLICT (organization_id) DO UPDATE SET status = EXCLUDED.status;
                RETURN NEW;
            END $$;
            REVOKE ALL ON FUNCTION guardian_sync_registry() FROM PUBLIC;
            CREATE TRIGGER organizations_registry AFTER INSERT OR UPDATE OF status ON organizations
                FOR EACH ROW EXECUTE FUNCTION guardian_sync_registry();

            GRANT SELECT ON migrations TO guardian_app;
            SQL);

        TenantTable::protect('organizations', ['SELECT', 'INSERT', 'UPDATE'], 'id');
        TenantTable::protect('memberships', ['SELECT', 'INSERT', 'UPDATE', 'DELETE']);
        DB::unprepared(<<<'SQL'
            CREATE POLICY memberships_self ON memberships FOR SELECT
                USING (user_id = guardian_lookup('app.user_id')::uuid);
            CREATE POLICY organizations_self ON organizations FOR SELECT
                USING (id IN (SELECT organization_id FROM memberships WHERE user_id = guardian_lookup('app.user_id')::uuid));
            SQL);
    }

    public function down(): void
    {
        DB::unprepared(<<<'SQL'
            DROP TABLE tenant_registry, sessions, memberships, users, organizations CASCADE;
            DROP FUNCTION guardian_sync_registry(), guardian_lookup(text), guardian_tenant();
            REVOKE SELECT ON migrations FROM guardian_app;
            SQL);
    }
};
