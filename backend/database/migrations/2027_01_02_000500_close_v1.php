<?php

declare(strict_types=1);

use App\Infrastructure\Persistence\TenantTable;
use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/** Clôture V1 : distributions et exécutions (ADR-030), installation restaurée (ADR-031), conservation (ADR-032). */
return new class extends Migration
{
    public function up(): void
    {
        // lease_generation augmente d'exactement 1 à chaque attribution (trigger) : c'est déjà le nombre de distributions.
        // Les missions créées avant cette migration gardent leur ancien décompte, plus strict : rien n'est réécrit ici,
        // car le rôle de migration ne voit aucune donnée client (RLS forcée).
        DB::unprepared(<<<'SQL'
            ALTER TABLE jobs ADD COLUMN max_deliveries smallint NOT NULL DEFAULT 10 CHECK (max_deliveries BETWEEN 1 AND 100);

            CREATE TABLE retention_settings (
                organization_id uuid PRIMARY KEY REFERENCES organizations (id),
                report_days integer NOT NULL CHECK (report_days BETWEEN 7 AND 365),
                evidence_days integer NOT NULL CHECK (evidence_days BETWEEN 90 AND 3650),
                updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
                CHECK (evidence_days >= report_days)
            );

            -- Une seule ligne, commune à l'installation. Posée par after-restore.sql, levée par guardian:restore-complete.
            CREATE TABLE installation_state (
                singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
                mode text NOT NULL DEFAULT 'normal' CHECK (mode IN ('normal', 'restored')),
                changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
            );
            INSERT INTO installation_state DEFAULT VALUES;
            GRANT SELECT, UPDATE (mode, changed_at) ON installation_state TO guardian_app;
            SQL);
        TenantTable::protect('retention_settings', ['SELECT', 'INSERT', 'UPDATE']);
    }

    public function down(): void
    {
        DB::unprepared('DROP TABLE installation_state; DROP TABLE retention_settings; ALTER TABLE jobs DROP COLUMN max_deliveries');
    }
};
