<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Jobs\JobFactory;
use App\Support\Problem;
use Illuminate\Support\Str;
use Tests\Support\Repository;
use Tests\Support\RunsScans;
use Tests\Support\Tenant;
use Tests\Support\World;
use Tests\TestCase;

final class ConnectionTest extends TestCase
{
    use RunsScans;

    private Tenant $a;

    protected function setUp(): void
    {
        parent::setUp();
        $this->a = $this->world->tenant('alpha');
        $this->actingAs($this->a->owner);
    }

    private function declare(array $override = []): array
    {
        return $this->postJson($this->a->url('connections'), $override + ['name' => 'gitlab-int', 'pool_id' => $this->a->poolId, 'type' => 'gitlab', 'base_url' => 'https://gitlab.synthetic.test'])->assertCreated()->json('data');
    }

    private function claim(array $agent, string $connection, int $status = 200): array
    {
        $response = $this->agentPost($agent['token'], 'jobs/claim', ['capacity' => 1, 'job_types' => ['connection.verify', 'repository.scan'], 'capabilities' => [...self::TOOLS, "connection.{$connection}"], 'supported_schema_versions' => [1], 'wait_seconds' => 0], $status);

        return $status === 204 ? [] : $response->json();
    }

    private function verify(array $connection, array $agent, array $result): void
    {
        $this->actingAs($this->a->owner)->postJson($this->a->url("connections/{$connection['id']}/verify"), [], options: JSON_FORCE_OBJECT)->assertStatus(202);
        $lease = $this->claim($agent, $connection['id']);
        $r = new Repository($this->a, $connection['id'], '', $agent);
        $this->attempt($r, $lease, 'start');
        $this->attempt($r, $lease, 'complete', ['result' => $result, 'artifact_ids' => []]);
        $this->ingest($this->a);
    }

    public function test_declare_verify_select_and_scan(): void
    {
        $connection = $this->declare();
        self::assertSame(['unverified', 0, null], [$connection['status'], $connection['agents_ready'], $connection['verification']]);
        $link = fn (string $key, int $status) => $this->actingAs($this->a->owner)->postJson($this->a->url("applications/{$this->a->applicationId}/resources"), ['connection_id' => $connection['id'], 'project_key' => $key])->assertStatus($status);
        $link('42', 409)->assertJsonPath('code', 'CONNECTION_NOT_VERIFIED');

        $agent = $this->world->agent($this->a, capabilities: [...self::TOOLS, "connection.{$connection['id']}"]);
        $this->agentPost($agent['token'], 'heartbeat', ['version' => 'test', 'capacity' => 2, 'active_attempts' => [], 'capabilities' => [...self::TOOLS, "connection.{$connection['id']}"]]);
        $this->verify($connection, $agent, self::verification(override: ['token' => ['scopes' => ['api'], 'expires_at' => '2027-06-01', 'write_access' => 'present'], 'warnings' => ['token_can_write']]));
        $seen = $this->actingAs($this->a->owner)->getJson($this->a->url("connections/{$connection['id']}"))->assertOk()->json('data');
        self::assertSame(['verified', 1, 'succeeded', 'present', ['token_can_write']], [$seen['status'], $seen['agents_ready'], $seen['job_status'], $seen['verification']['token']['write_access'], $seen['verification']['warnings']]);

        $link('99', 422)->assertJsonPath('code', 'PROJECT_NOT_ALLOWED');
        $link('equipe/../autre', 422);
        $link('equipe/service', 201)->assertJsonPath('data.default_ref', 'refs/heads/main');
        $resource = $link('42', 201)->assertJsonPath('data.display_name', 'synthetic/projet-42')->assertJsonPath('data.assessment.state', 'not_evaluated')->json('data');
        $link('42', 409);

        $scan = $this->postJson($this->a->url("applications/{$this->a->applicationId}/scans"), ['resource_id' => $resource['id']], ['Idempotency-Key' => $key = (string) Str::uuid7()])->assertStatus(202)->json('data');
        self::assertSame($scan['id'], $this->postJson($this->a->url("applications/{$this->a->applicationId}/scans"), ['resource_id' => $resource['id']], ['Idempotency-Key' => $key])->assertStatus(202)->json('data.id'));
        $lease = $this->claim($agent, $connection['id']);
        self::assertEquals((object) ['project_key' => '42', 'ref' => 'refs/heads/main'], (object) $lease['parameters']['locator']);
        self::assertContains("connection.{$connection['id']}", $lease['required_capabilities']);
    }

    public function test_mission_is_only_given_to_an_agent_that_holds_the_connection(): void
    {
        $r = $this->repository($this->a);
        $other = $this->world->agent($this->a, name: 'autre', capabilities: self::TOOLS);
        $this->actingAs($this->a->owner)->postJson($this->a->url("applications/{$this->a->applicationId}/scans"), ['resource_id' => $r->resourceId])->assertStatus(202);
        // L'annoncer au moment du claim ne suffit pas : la capacité doit aussi être enregistrée par le heartbeat.
        $this->claim($other, $r->connectionId, 204);
        $this->claim($r->agent, (string) Str::uuid7(), 204);
        $this->claim($r->agent, $r->connectionId);
    }

    public function test_github_follows_the_same_path_as_gitlab(): void
    {
        $connection = $this->declare(['type' => 'github', 'base_url' => 'https://github.com']);
        $agent = $this->world->agent($this->a, capabilities: [...self::TOOLS, "connection.{$connection['id']}"]);
        $this->verify($connection, $agent, self::verification(override: ['provider' => 'github', 'host' => 'github.com', 'provider_version' => null, 'token' => ['scopes' => ['read:org'], 'expires_at' => null, 'write_access' => 'none'], 'warnings' => ['anonymous_access']]));
        self::assertSame(['github', 'verified'], [($seen = $this->actingAs($this->a->owner)->getJson($this->a->url("connections/{$connection['id']}"))->json('data'))['type'], $seen['status']]);
        $resource = $this->postJson($this->a->url("applications/{$this->a->applicationId}/resources"), ['connection_id' => $connection['id'], 'project_key' => '42'])->assertStatus(201)->json('data');
        $this->postJson($this->a->url("applications/{$this->a->applicationId}/scans"), ['resource_id' => $resource['id']])->assertStatus(202);
        self::assertSame('repository.scan', $this->claim($agent, $connection['id'])['type']);
        $this->postJson($this->a->url('connections'), ['name' => 'x', 'pool_id' => $this->a->poolId, 'type' => 'bitbucket', 'base_url' => 'https://git.synthetic.test'])->assertStatus(422);
    }

    public function test_failed_and_mismatched_verifications_are_explicit(): void
    {
        $connection = $this->declare();
        $agent = $this->world->agent($this->a, capabilities: ["connection.{$connection['id']}"]);
        $this->verify($connection, $agent, self::verification(override: ['host' => 'autre.synthetic.test']));
        $get = fn () => $this->actingAs($this->a->owner)->getJson($this->a->url("connections/{$connection['id']}"))->json('data');
        self::assertSame(['failed', 'HOST_MISMATCH', null], [$get()['status'], $get()['error_code'], $get()['verification']]);
        $this->verify($connection, $agent, self::verification(override: ['provider' => 'github']));
        self::assertSame(['failed', 'HOST_MISMATCH', null], [$get()['status'], $get()['error_code'], $get()['verification']]);
        $this->verify($connection, $agent, self::verification());
        self::assertSame(['verified', null], [$get()['status'], $get()['error_code']]);

        $this->postJson($this->a->url("connections/{$connection['id']}/verify"), [], options: JSON_FORCE_OBJECT)->assertStatus(202);
        $lease = $this->claim($agent, $connection['id']);
        $r = new Repository($this->a, $connection['id'], '', $agent);
        $this->attempt($r, $lease, 'fail', ['error_code' => 'AUTH_INVALID', 'retryable' => false]);
        $this->ingest($this->a);
        self::assertSame(['failed', 'AUTH_INVALID'], [$get()['status'], $get()['error_code']]);
        self::assertNotNull($get()['verification'], 'la dernière vérification réussie reste consultable');
    }

    public function test_a_credential_or_unsafe_address_has_no_place_in_a_connection(): void
    {
        foreach ([['credential' => 'x'], ['token' => 'x'], ['base_url' => 'http://gitlab.synthetic.test'], ['base_url' => 'https://u:p@gitlab.synthetic.test'], ['base_url' => 'https://gitlab.synthetic.test/groupe'], ['type' => 'bitbucket']] as $bad) {
            $this->postJson($this->a->url('connections'), $bad + ['name' => 'x', 'pool_id' => $this->a->poolId, 'type' => 'gitlab', 'base_url' => 'https://gitlab.synthetic.test'])->assertStatus(422);
        }
        World::root()->update("UPDATE agent_pools SET allowed_job_types = '[\"repository.scan\"]'");
        $this->postJson($this->a->url('connections'), ['name' => 'x', 'pool_id' => $this->a->poolId, 'type' => 'gitlab', 'base_url' => 'https://gitlab.synthetic.test'])->assertStatus(422)->assertJsonPath('code', 'JOB_TYPE_FORBIDDEN');
    }

    public function test_active_scans_are_bounded_per_organization(): void
    {
        config(['guardian.inventory.max_active_scans' => 2]);
        $r = $this->repository($this->a);
        $post = fn () => $this->actingAs($this->a->owner)->postJson($this->a->url("applications/{$this->a->applicationId}/scans"), ['resource_id' => $r->resourceId]);
        $post()->assertStatus(202);
        $post()->assertStatus(202);
        $post()->assertStatus(429)->assertJsonPath('code', 'TOO_MANY_SCANS');
        self::assertSame(2, (int) World::root()->selectOne("SELECT count(*) AS n FROM jobs WHERE type = 'repository.scan'")->n);
        $b = $this->world->tenant('beta');
        $rb = $this->repository($b);
        $this->actingAs($b->owner)->postJson($b->url("applications/{$b->applicationId}/scans"), ['resource_id' => $rb->resourceId])->assertStatus(202);
    }

    public function test_job_parameters_cannot_carry_an_address_or_command(): void
    {
        foreach (['url' => 'https://x', 'command' => 'id', 'token' => 'x'] as $field => $value) {
            try {
                $this->world->in($this->a->id, fn () => app(JobFactory::class)->create($this->a->poolId, 'connection.verify', (object) ['connection_id' => (string) Str::uuid7(), $field => $value]));
                self::fail($field);
            } catch (Problem $e) {
                self::assertSame(422, $e->status);
            }
        }
    }
}
