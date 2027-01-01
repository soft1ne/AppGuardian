<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Tenancy\TenantContext;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use LogicException;
use Tests\Support\World;
use Tests\TestCase;

/** AC-02 et section 8.2, avec le rôle guardian_app réel. */
final class SchemaSecurityTest extends TestCase
{
    /** Tables globales volontairement sans RLS. Toute nouvelle table doit être classée ici ou protégée. */
    private const GLOBAL = ['migrations', 'sessions', 'tenant_registry', 'users'];

    public function test_application_role_has_least_privilege(): void
    {
        $role = DB::selectOne('SELECT current_user AS name, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole FROM pg_roles WHERE rolname = current_user');
        self::assertSame(['guardian_app', false, false, false, false], array_values((array) $role));
        self::assertSame(0, (int) DB::selectOne("SELECT count(*) AS n FROM pg_class WHERE relnamespace = 'public'::regnamespace AND pg_get_userbyid(relowner) = 'guardian_app'")->n);
        self::assertSame(0, (int) DB::selectOne("SELECT count(*) AS n FROM information_schema.role_table_grants WHERE grantee = 'guardian_app' AND privilege_type IN ('TRUNCATE', 'REFERENCES', 'TRIGGER')")->n);
    }

    public function test_every_tenant_table_is_protected(): void
    {
        $tables = World::root()->select("SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
            EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'organization_id' AND a.attnotnull) AS has_org,
            EXISTS (SELECT FROM pg_policy p WHERE p.polrelid = c.oid AND p.polcmd = '*' AND p.polwithcheck IS NOT NULL) AS has_policy
            FROM pg_class c WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r'");
        self::assertGreaterThan(15, count($tables));
        foreach ($tables as $table) {
            if (in_array($table->relname, self::GLOBAL, true)) {
                continue;
            }
            self::assertTrue($table->relrowsecurity && $table->relforcerowsecurity && $table->has_policy, $table->relname);
            self::assertTrue($table->has_org || $table->relname === 'organizations', $table->relname);
        }
    }

    public function test_foreign_keys_between_tenant_tables_include_the_organization(): void
    {
        $unsafe = World::root()->select("SELECT con.conrelid::regclass::text AS source, con.confrelid::regclass::text AS target FROM pg_constraint con
            WHERE con.contype = 'f' AND con.confrelid::regclass::text NOT IN ('organizations', 'users')
              AND NOT EXISTS (SELECT FROM pg_attribute a WHERE a.attrelid = con.conrelid AND a.attnum = ANY(con.conkey) AND a.attname = 'organization_id')");
        self::assertSame([], $unsafe);
    }

    public function test_without_context_nothing_is_visible_or_writable(): void
    {
        $this->world->tenant('alpha');
        foreach (['organizations', 'memberships', 'zones', 'agent_pools', 'applications', 'audit_logs', 'jobs'] as $table) {
            self::assertSame(0, DB::table($table)->count(), $table);
        }
        self::assertSame(0, DB::table('applications')->update(['name' => 'x']));
        $this->expectException(QueryException::class);
        $this->expectExceptionMessage('row-level security');
        DB::table('zones')->insert(['id' => (string) Str::uuid7(), 'organization_id' => (string) Str::uuid7(), 'name' => 'x', 'network_mode' => 'airgap']);
    }

    public function test_context_does_not_survive_the_transaction_on_the_same_connection(): void
    {
        $a = $this->world->tenant('alpha');
        $b = $this->world->tenant('beta');
        $pid = DB::selectOne('SELECT pg_backend_pid() AS pid')->pid;
        $seen = fn () => DB::table('applications')->pluck('id')->all();
        self::assertSame([$a->applicationId], $this->world->in($a->id, $seen));
        self::assertSame([], $seen());
        self::assertSame([$b->applicationId], $this->world->in($b->id, $seen));
        try {
            $this->world->in($a->id, fn () => throw new \RuntimeException('rollback'));
        } catch (\RuntimeException) {
        }
        self::assertSame([], $seen());
        self::assertSame($pid, DB::selectOne('SELECT pg_backend_pid() AS pid')->pid, 'même connexion physique');
    }

    public function test_cross_tenant_writes_and_references_are_rejected(): void
    {
        $a = $this->world->tenant('alpha');
        $b = $this->world->tenant('beta');
        $attempts = [
            fn () => DB::table('zones')->insert(['id' => (string) Str::uuid7(), 'organization_id' => $b->id, 'name' => 'x', 'network_mode' => 'airgap']),
            fn () => DB::table('applications')->where('id', $a->applicationId)->update(['organization_id' => $b->id]),
            // FK composite : zone du tenant B depuis le tenant A.
            fn () => DB::table('environments')->insert(['id' => (string) Str::uuid7(), 'organization_id' => $a->id, 'application_id' => $a->applicationId, 'zone_id' => $b->zoneId, 'slug' => 'x', 'kind' => 'dev']),
        ];
        foreach ($attempts as $i => $attempt) {
            try {
                $this->world->in($a->id, $attempt);
                self::fail("écriture inter-tenant acceptée ({$i})");
            } catch (QueryException $e) {
                self::assertContains($e->getCode(), ['42501', '23503']);
            }
        }
        self::assertSame(0, $this->world->in($a->id, fn () => DB::table('applications')->where('id', $b->applicationId)->update(['name' => 'x'])));
    }

    public function test_application_role_cannot_bypass_protections(): void
    {
        $a = $this->world->tenant('alpha');
        foreach ([
            'TRUNCATE applications', 'DROP TABLE applications', 'ALTER TABLE applications DISABLE ROW LEVEL SECURITY',
            'DROP POLICY applications_tenant ON applications', 'CREATE TABLE evil (id int)', 'SET ROLE guardian_migrator',
            'UPDATE audit_logs SET action = \'x\'', 'DELETE FROM audit_logs', 'DELETE FROM jobs', 'INSERT INTO tenant_registry VALUES (gen_random_uuid(), \'active\')',
        ] as $sql) {
            try {
                $this->world->in($a->id, fn () => DB::unprepared($sql));
                self::fail("accepté : {$sql}");
            } catch (QueryException $e) {
                self::assertContains($e->getCode(), ['42501', '42P01'], $sql);
            }
        }
    }

    public function test_identity_lookup_policies_are_inert_inside_a_tenant_context(): void
    {
        $a = $this->world->tenant('alpha');
        $b = $this->world->tenant('beta');
        $visible = $this->world->in($a->id, function () use ($b) {
            DB::select("SELECT set_config('app.user_id', ?, true)", [$b->owner->id]);

            return DB::table('memberships')->pluck('organization_id')->unique()->all();
        });
        self::assertSame([$a->id], $visible);
    }

    public function test_nested_context_switch_is_refused(): void
    {
        $a = $this->world->tenant('alpha');
        $b = $this->world->tenant('beta');
        $this->expectException(LogicException::class);
        $this->world->in($a->id, fn () => app(TenantContext::class)->run($b->id, fn () => null));
    }

    public function test_migrations_are_reversible_on_an_empty_database(): void
    {
        $this->asMigrator(function (): void {
            self::assertSame(0, Artisan::call('migrate:rollback', ['--force' => true]), Artisan::output());
            self::assertSame(0, Artisan::call('migrate', ['--force' => true]), Artisan::output());
        });
        $this->world->tenant('alpha');
        self::assertSame(1, DB::table('tenant_registry')->count());
    }
}
