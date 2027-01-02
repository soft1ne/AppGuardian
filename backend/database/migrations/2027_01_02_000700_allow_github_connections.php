<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

/** GitHub en lecture (ADR-043). Le type n'est qu'une étiquette : aucune règle métier n'en dépend. */
return new class extends Migration
{
    public function up(): void
    {
        DB::statement("ALTER TABLE connections DROP CONSTRAINT connections_type_check, ADD CONSTRAINT connections_type_check CHECK (type IN ('gitlab', 'github'))");
    }

    public function down(): void
    {
        DB::statement("ALTER TABLE connections DROP CONSTRAINT connections_type_check, ADD CONSTRAINT connections_type_check CHECK (type IN ('gitlab'))");
    }
};
