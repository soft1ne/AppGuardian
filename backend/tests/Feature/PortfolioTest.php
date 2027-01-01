<?php

declare(strict_types=1);

namespace Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Str;
use Tests\Support\World;
use Tests\TestCase;

final class PortfolioTest extends TestCase
{
    public function test_optimistic_concurrency(): void
    {
        $t = $this->world->tenant('alpha');
        $this->actingAs($t->owner);
        $url = $t->url("applications/{$t->applicationId}");
        $this->getJson($url)->assertOk()->assertHeader('ETag', '"1"');
        $this->patchJson($url, ['name' => 'A'])->assertStatus(428);
        $this->patchJson($url, ['name' => 'A'], ['If-Match' => '"1"'])->assertOk()->assertHeader('ETag', '"2"')->assertJsonPath('data.name', 'A');
        $this->patchJson($url, ['name' => 'B'], ['If-Match' => '"1"'])->assertStatus(412);
        $this->patchJson($url, ['slug' => 'interdit'], ['If-Match' => '"2"'])->assertStatus(422);
        $this->postJson("{$url}/archive", ['reason' => 'fin de vie'])->assertOk()->assertJsonPath('data.version', 3);
        $this->postJson("{$url}/archive", ['reason' => 'fin de vie'])->assertOk()->assertJsonPath('data.version', 3);
        $this->patchJson($url, ['name' => 'C'], ['If-Match' => '"3"'])->assertStatus(409)->assertJsonPath('code', 'APPLICATION_ARCHIVED');
        $this->getJson($t->url('applications'))->assertJsonCount(0, 'data');
        $this->getJson($t->url('applications?archived=true'))->assertJsonCount(1, 'data');
        self::assertSame(['applications.archived', 'applications.updated'], World::root()->table('audit_logs')->where('action', 'like', 'applications.%')->orderBy('action')->pluck('action')->all());
    }

    public function test_idempotency_key(): void
    {
        $t = $this->world->tenant('alpha');
        $this->actingAs($t->owner);
        $headers = ['Idempotency-Key' => (string) Str::uuid7()];
        $body = ['slug' => 'api', 'name' => 'API', 'criticality' => 'low'];
        $first = $this->postJson($t->url('applications'), $body, $headers)->assertCreated()->json('data.id');
        self::assertSame($first, $this->postJson($t->url('applications'), array_reverse($body), $headers)->assertCreated()->json('data.id'));
        $this->postJson($t->url('applications'), ['name' => 'Autre'] + $body, $headers)->assertStatus(409)->assertJsonPath('code', 'IDEMPOTENCY_CONFLICT');
        $this->postJson($t->url('applications'), $body)->assertStatus(409)->assertJsonPath('code', 'CONFLICT');
        $this->postJson($t->url('applications'), $body, ['Idempotency-Key' => 'abc'])->assertStatus(422);
        // Le jeton d'enrollment n'est jamais réaffiché.
        $url = $t->url("pools/{$t->poolId}/enrollment-tokens");
        $issued = $this->postJson($url, ['expires_in' => 60], $headers)->assertCreated()->json('data');
        $replayed = $this->postJson($url, ['expires_in' => 60], $headers)->assertCreated()->json('data');
        self::assertNotNull($issued['token']);
        self::assertNull($replayed['token']);
        self::assertSame($issued['id'], $replayed['id']);
    }

    public function test_cursor_pagination_is_complete_and_strict(): void
    {
        $t = $this->world->tenant('alpha');
        $this->actingAs($t->owner);
        for ($i = 0; $i < 6; $i++) {
            $this->postJson($t->url('zones'), ['name' => "Z{$i}", 'network_mode' => 'airgap'])->assertCreated();
        }
        // Dates identiques : l'UUID départage.
        World::root()->update("UPDATE zones SET created_at = '2027-01-01T00:00:00.123456Z'");
        $seen = [];
        $cursor = null;
        do {
            $page = $this->getJson($t->url('zones?limit=3'.($cursor ? '&cursor='.$cursor : '')))->assertOk();
            array_push($seen, ...array_column($page->json('data'), 'id'));
            $cursor = $page->json('meta.next_cursor');
        } while ($cursor !== null);
        self::assertCount(7, array_unique($seen));
        self::assertCount(7, $seen);
        foreach (['limit=0', 'limit=101', 'limit=abc', 'cursor=!!', 'cursor='.base64_encode('["x","y"]'), 'inconnu=1', 'limit[]=1'] as $query) {
            $this->getJson($t->url('zones?'.$query))->assertStatus(422);
        }
        $this->getJson($t->url('applications?q='.urlencode("%' OR 1=1 --")))->assertOk()->assertJsonCount(0, 'data');
        $this->getJson($t->url('audit-events?action=zones.created&limit=100&from=2027-01-01T00:00:00Z'))->assertOk()->assertJsonCount(6, 'data');
    }

    public function test_overview_never_claims_compliance(): void
    {
        $t = $this->world->tenant('alpha');
        $this->world->agent($t);
        $this->world->job($t);
        $this->actingAs($t->owner)->getJson($t->url('overview'))->assertOk()->assertJsonPath('data.compliance', 'not_evaluated')->assertJsonPath('data.sources', ['not_evaluated' => 1])
            ->assertJsonPath('data.jobs.pending', 1)->assertJsonPath('data.agents', ['online' => 0, 'offline' => 1, 'revoked' => 0]);
    }

    public function test_bootstrap_admin_works_only_once(): void
    {
        $this->artisan('guardian:bootstrap-admin')
            ->expectsQuestion('Adresse e-mail du propriétaire', 'Admin@Example.test')
            ->expectsQuestion('Identifiant court de l\'organisation (a-z, 0-9, -)', 'acme')
            ->expectsQuestion('Nom de l\'organisation', 'Acme')
            ->expectsQuestion('Mot de passe (12 caractères minimum)', World::PASSWORD)
            ->expectsQuestion('Confirmation', World::PASSWORD)->assertSuccessful();
        $this->postJson('/api/v1/auth/login', ['email' => 'admin@example.test', 'password' => World::PASSWORD])->assertOk()->assertJsonPath('data.organizations.0.role', 'owner');
        $this->artisan('guardian:bootstrap-admin')->assertFailed();
    }

    public function test_health_endpoints_reveal_only_a_status(): void
    {
        $this->getJson('/health/live')->assertOk()->assertExactJson(['status' => 'alive']);
        $this->getJson('/health/ready')->assertOk()->assertExactJson(['status' => 'ready']);
        World::root()->statement('CREATE TEMP TABLE backup AS SELECT * FROM migrations');
        World::root()->delete('DELETE FROM migrations WHERE id = (SELECT max(id) FROM migrations)');
        try {
            $this->getJson('/health/ready')->assertStatus(503)->assertExactJson(['status' => 'unavailable']);
        } finally {
            World::root()->statement('INSERT INTO migrations SELECT * FROM backup b WHERE NOT EXISTS (SELECT FROM migrations m WHERE m.id = b.id)');
        }
    }

    public function test_migrate_command_requires_the_migrator_role(): void
    {
        self::assertSame(1, Artisan::call('guardian:migrate'));
        self::assertSame(0, $this->asMigrator(fn () => Artisan::call('guardian:migrate')));
    }
}
