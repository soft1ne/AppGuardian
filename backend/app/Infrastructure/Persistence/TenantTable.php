<?php

declare(strict_types=1);

namespace App\Infrastructure\Persistence;

use Illuminate\Support\Facades\DB;
use InvalidArgumentException;

/** Applique la protection tenant standard à une table (utilisé par les migrations). */
final class TenantTable
{
    /** @param list<string> $privileges droits accordés à guardian_app */
    public static function protect(string $table, array $privileges, string $column = 'organization_id'): void
    {
        foreach ([$table, $column] as $identifier) {
            if (! preg_match('/^[a-z_]+$/', $identifier)) {
                throw new InvalidArgumentException('Identifiant SQL invalide.');
            }
        }
        $grants = implode(', ', array_intersect(['SELECT', 'INSERT', 'UPDATE', 'DELETE'], $privileges));
        DB::unprepared(<<<SQL
            ALTER TABLE {$table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {$table} FORCE ROW LEVEL SECURITY;
            CREATE POLICY {$table}_tenant ON {$table}
                USING ({$column} = guardian_tenant()) WITH CHECK ({$column} = guardian_tenant());
            REVOKE ALL ON {$table} FROM PUBLIC;
            GRANT {$grants} ON {$table} TO guardian_app;
            SQL);
    }
}
