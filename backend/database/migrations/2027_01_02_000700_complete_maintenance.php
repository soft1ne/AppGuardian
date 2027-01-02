<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/** GitHub en lecture (ADR-043) : le type n'est qu'une étiquette. Index : savoir si un paquet déployé vient du code ou de l'image. */
return new class extends Migration
{
    public function up(): void
    {
        DB::statement("ALTER TABLE connections DROP CONSTRAINT connections_type_check, ADD CONSTRAINT connections_type_check CHECK (type IN ('gitlab', 'github'))");
        DB::statement('CREATE INDEX components_name ON components (organization_id, ecosystem, name)');
        DB::statement('CREATE INDEX snapshot_components_component ON snapshot_components (organization_id, component_id)');
    }

    public function down(): void
    {
        DB::statement('DROP INDEX components_name, snapshot_components_component');
        DB::statement("ALTER TABLE connections DROP CONSTRAINT connections_type_check, ADD CONSTRAINT connections_type_check CHECK (type IN ('gitlab'))");
    }
};
