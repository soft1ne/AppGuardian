<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Agents\Enrollment;
use App\Domain\Jobs\ArtifactIntake;
use App\Domain\Jobs\AttemptProtocol;
use App\Domain\Jobs\JobCancellation;
use App\Domain\Jobs\JobClaimer;
use App\Domain\Jobs\LeaseProof;
use App\Domain\Jobs\LeaseSweeper;
use App\Infrastructure\Crypto\OpaqueToken;
use App\Infrastructure\Persistence\Outbox;
use App\Jobs\PublishOutboxEvent;
use App\Support\Problem;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\Race;
use Tests\Support\Tenant;
use Tests\Support\World;
use Tests\TestCase;

/** Phase 2 : AC-03 à AC-07 et AC-18, sur un vrai PostgreSQL et avec de vrais processus concurrents. */
final class LeaseProtocolTest extends TestCase
{
    private Tenant $a;

    protected function setUp(): void
    {
        parent::setUp();
        $this->a = $this->world->tenant('alpha');
    }

    // ------------------------------------------------------------------ outils

    private function claimBody(array $override = []): array
    {
        return $override + ['capacity' => 1, 'job_types' => ['diagnostic.ping'], 'capabilities' => ['diagnostic.ping.v1'], 'supported_schema_versions' => [1], 'wait_seconds' => 0];
    }

    private function claim(array $agent, int $expected = 200): array
    {
        $response = $this->agentPost($agent['token'], 'jobs/claim', $this->claimBody(), $expected);

        return $expected === 204 ? [] : $response->json();
    }

    private function act(array $agent, array $lease, string $verb, array $body = [], int $expected = 200): TestResponse
    {
        return $this->agentPost($agent['token'], "jobs/{$lease['job_id']}/attempts/{$lease['attempt_id']}/{$verb}",
            $body + ['generation' => $lease['generation'], 'lease_token' => $lease['lease_token']], $expected);
    }

    private function pingResult(array $lease): array
    {
        return ['result' => ['schema_version' => 1, 'nonce' => $lease['parameters']['nonce']], 'artifact_ids' => []];
    }

    private function upload(array $agent, array $lease, string $content, string $key = 'rapport.json', array $headers = []): TestResponse
    {
        $this->app->forgetScopedInstances();
        $headers += [
            'Authorization' => "Bearer {$agent['token']}", 'Content-Type' => 'application/octet-stream', 'Accept' => 'application/json',
            'X-Content-SHA256' => hash('sha256', $content), 'X-Content-Size' => (string) strlen($content),
            'X-Lease-Generation' => (string) $lease['generation'], 'X-Lease-Token' => $lease['lease_token'],
        ];

        return $this->call('PUT', "/api/v1/agents/jobs/{$lease['job_id']}/attempts/{$lease['attempt_id']}/artifacts/{$key}", [], [], [], $this->transformHeadersToServerVars($headers), $content);
    }

    private function row(string $table, string $id): object
    {
        return World::root()->selectOne("SELECT * FROM {$table} WHERE id = ?", [$id]);
    }

    private function rows(string $sql, array $bindings = []): int
    {
        return (int) World::root()->selectOne("SELECT count(*) AS n FROM {$sql}", $bindings)->n;
    }

    private function expire(array $lease): void
    {
        World::elapse($lease['attempt_id'], 91);
        self::assertSame(1, app(LeaseSweeper::class)->sweep());
    }

    private function retryNow(array $lease): void
    {
        World::makeDue($lease['job_id']);
        self::assertSame(1, app(LeaseSweeper::class)->promoteRetries());
    }

    /** @return list<string> */
    private function storedFiles(): array
    {
        $root = config('guardian.storage_path');
        $files = [];
        if (is_dir($root)) {
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($root, \FilesystemIterator::SKIP_DOTS)) as $file) {
                $files[] = $file->getPathname();
            }
        }

        return $files;
    }

    // ------------------------------------------------------------------ AC-03 enrollment

    private function enrollBody(string $token, array $override = []): array
    {
        return $override + ['enrollment_token' => $token, 'name' => 'agent-01', 'protocol_version' => 1, 'version' => '0.1.0', 'capabilities' => ['diagnostic.ping.v1']];
    }

    public function test_ac03_concurrent_enrollment_creates_a_single_identity(): void
    {
        $token = $this->world->in($this->a->id, fn () => app(Enrollment::class)->issueToken($this->a->poolId, 600, null))['token'];
        $results = Race::run(6, fn (int $i) => app(Enrollment::class)->enroll($token, "agent-{$i}", 1, 'test', [])['agent_id']);
        self::assertCount(1, array_filter($results, fn ($r) => ! str_starts_with((string) $r, 'error:')), json_encode($results));
        self::assertCount(5, array_keys($results, 'error:ENROLLMENT_INVALID', true));
        self::assertSame(1, $this->rows('agents'));
        self::assertSame(1, $this->rows('agent_credentials'));
    }

    public function test_ac03_expired_revoked_used_and_unknown_tokens_are_refused_identically(): void
    {
        $issue = fn (): array => $this->world->in($this->a->id, fn () => app(Enrollment::class)->issueToken($this->a->poolId, 600, null));
        [$expired, $revoked, $used] = [$issue(), $issue(), $issue()];
        World::root()->update("UPDATE enrollment_tokens SET created_at = created_at - interval '1 hour', expires_at = expires_at - interval '1 hour' WHERE id = ?", [$expired['id']]);
        $this->actingAs($this->a->owner)->postJson($this->a->url("enrollment-tokens/{$revoked['id']}/revoke"), ['reason' => 'jeton égaré'])->assertNoContent();
        $this->agentPost('x', 'enroll', $this->enrollBody($used['token']), 201);
        foreach ([$expired['token'], $revoked['token'], $used['token'], 'enr_'.str_repeat('A', 43)] as $token) {
            $this->agentPost('x', 'enroll', $this->enrollBody($token), 401)->assertJsonPath('code', 'ENROLLMENT_INVALID');
        }
        self::assertSame(1, $this->rows('agents'));
        self::assertSame(1, $this->rows("audit_logs WHERE action = 'agents.enrollment_token.revoked'"));
        // Un protocole refusé ne consomme pas le jeton.
        $fresh = $issue();
        $this->agentPost('x', 'enroll', $this->enrollBody($fresh['token'], ['protocol_version' => 2]), 409);
        $this->agentPost('x', 'enroll', $this->enrollBody($fresh['token']), 201);
    }

    public function test_credentials_are_hashed_rotated_with_overlap_and_revocable(): void
    {
        $agent = $this->world->agent($this->a);
        $beat = ['version' => '0.1.0', 'capabilities' => ['diagnostic.ping.v1'], 'capacity' => 2, 'active_attempts' => []];
        $dump = json_encode(World::root()->select('SELECT to_jsonb(c) FROM agent_credentials c UNION ALL SELECT to_jsonb(e) FROM enrollment_tokens e UNION ALL SELECT to_jsonb(l) FROM audit_logs l'));
        self::assertStringNotContainsString($agent['token'], $dump);
        self::assertDoesNotMatchRegularExpression('/(agt|enr|lse)_[A-Za-z0-9_-]{20}/', $dump);

        $new = $this->agentPost($agent['token'], 'rotate-token', [], 201)->json('token');
        $this->agentPost($agent['token'], 'heartbeat', $beat);
        $this->agentPost($new, 'heartbeat', $beat);
        self::assertSame(1, World::root()->update("UPDATE agent_credentials SET expires_at = expires_at - interval '121 seconds' WHERE token_hash = ?", [OpaqueToken::hash($agent['token'])]));
        $this->agentPost($agent['token'], 'heartbeat', $beat, 401);
        $this->agentPost($new, 'heartbeat', $beat);

        $this->world->job($this->a);
        $lease = $this->claim(['token' => $new]);
        $this->actingAs($this->a->owner)->postJson($this->a->url("agents/{$agent['agent_id']}/revoke"), ['reason' => 'poste compromis'])->assertNoContent();
        $this->act(['token' => $new], $lease, 'start', [], 401);
        $this->claim(['token' => $new], 401);
    }

    public function test_concurrent_rotations_leave_a_single_successor(): void
    {
        $agent = $this->world->agent($this->a);
        $results = Race::run(6, fn () => app(Enrollment::class)->rotate(app(Enrollment::class)->authenticate($agent['token']))['token']);
        self::assertCount(6, $results);
        self::assertSame(1, $this->rows('agent_credentials WHERE revoked_at IS NULL AND token_hash <> ?', [OpaqueToken::hash($agent['token'])]));
    }

    public function test_a_credential_revoked_after_authentication_can_no_longer_act(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $old = app(Enrollment::class)->authenticate($agent['token']);
        $new = app(Enrollment::class)->authenticate(app(Enrollment::class)->rotate($old)['token']);
        app(Enrollment::class)->rotate($new); // révoque $old, dont l'identité déjà résolue reste en mémoire
        foreach ([
            fn () => app(Enrollment::class)->rotate($old),
            fn () => app(JobClaimer::class)->claim($old, ['diagnostic.ping'], ['diagnostic.ping.v1'], [1]),
        ] as $action) {
            try {
                $action();
                self::fail('identité révoquée acceptée');
            } catch (Problem $e) {
                self::assertSame(401, $e->status);
            }
        }
    }

    public function test_one_agent_cannot_hold_several_long_polls(): void
    {
        $agent = $this->world->agent($this->a);
        $claim = fn (int $wait): float => $this->timedClaim($agent, $wait);
        $durations = Race::run(4, fn () => $claim(3));
        sort($durations);
        self::assertGreaterThan(2.5, $durations[3], 'une attente longue reste possible');
        self::assertLessThan(1.5, $durations[2], 'les suivantes répondent immédiatement');
        self::assertGreaterThan(2.5, $claim(3), 'la place est rendue à la fin de la requête');
    }

    public function test_long_polls_are_bounded_per_organization_and_globally(): void
    {
        config(['guardian.polling.per_organization' => 2, 'guardian.polling.total' => 3]);
        $b = $this->world->tenant('beta');
        $agents = [...array_map(fn () => $this->world->agent($this->a), range(1, 4)), ...array_map(fn () => $this->world->agent($b), range(1, 2))];
        $durations = Race::run(6, fn (int $i) => $this->timedClaim($agents[$i], 3));
        $waiting = array_map(fn (float $d) => $d > 2.5, $durations);
        self::assertSame(3, count(array_filter($waiting)), 'plafond global');
        self::assertLessThanOrEqual(2, count(array_filter(array_slice($waiting, 0, 4))), 'plafond par organisation');
        // Sans place d'attente, une mission disponible est tout de même distribuée.
        config(['guardian.polling.total' => 0]);
        $this->world->job($this->a);
        $this->claim($agents[0]);
    }

    public function test_an_undelivered_claim_is_requeued_but_a_started_one_is_not(): void
    {
        $agent = $this->world->agent($this->a);
        $identity = app(Enrollment::class)->authenticate($agent['token']);
        $jobId = $this->world->job($this->a);
        $lease = $this->claim($agent);
        self::assertTrue(app(JobClaimer::class)->undelivered($identity, $jobId, $lease['attempt_id']));
        self::assertSame('retry_wait', $this->row('jobs', $jobId)->status);
        $this->act($agent, $lease, 'start', [], 409); // si l'agent avait tout de même reçu la réponse
        self::assertFalse(app(JobClaimer::class)->undelivered($identity, $jobId, $lease['attempt_id']));
        $this->retryNow($lease);
        $second = $this->claim($agent);
        $this->act($agent, $second, 'start');
        self::assertFalse(app(JobClaimer::class)->undelivered($identity, $jobId, $second['attempt_id']));
        self::assertSame('running', $this->row('jobs', $jobId)->status);
    }

    /** ADR-030 : une attribution que personne ne démarre ne consomme aucune exécution, mais leur nombre reste borné. */
    public function test_undelivered_claims_never_consume_an_execution_and_are_bounded(): void
    {
        $agent = $this->world->agent($this->a);
        $identity = app(Enrollment::class)->authenticate($agent['token']);
        $jobId = $this->world->job($this->a);
        for ($i = 1; $i <= 9; $i++) {
            $lease = $this->claim($agent);
            self::assertSame($i, $lease['generation']);
            // En alternance : réponse jamais remise, puis agent mort avant de démarrer.
            $i % 2 === 1 ? self::assertTrue(app(JobClaimer::class)->undelivered($identity, $jobId, $lease['attempt_id'])) : $this->expire($lease);
            self::assertSame(['retry_wait', 0], [$this->row('jobs', $jobId)->status, $this->row('jobs', $jobId)->attempts_count]);
            $this->act($agent, $lease, 'start', [], 409);
            $this->retryNow($lease);
        }
        $last = $this->claim($agent);
        self::assertSame(10, $last['generation']);
        $this->expire($last);
        self::assertSame(['failed', 0, 10], [$this->row('jobs', $jobId)->status, $this->row('jobs', $jobId)->attempts_count, $this->row('jobs', $jobId)->lease_generation]);
        self::assertSame('DELIVERY_EXHAUSTED', $this->row('job_attempts', $last['attempt_id'])->error_code);
        self::assertSame(1, $this->rows("outbox_events WHERE event_type = 'job.failed'"));
        $this->claim($agent, 204);
    }

    public function test_only_started_attempts_count_as_executions(): void
    {
        $agent = $this->world->agent($this->a);
        $identity = app(Enrollment::class)->authenticate($agent['token']);
        $jobId = $this->world->job($this->a);
        for ($run = 1; $run <= 3; $run++) {
            $ghost = $this->claim($agent);
            app(JobClaimer::class)->undelivered($identity, $jobId, $ghost['attempt_id']);
            $this->retryNow($ghost);
            $lease = $this->claim($agent);
            $this->act($agent, $lease, 'start');
            $this->act($agent, $lease, 'start'); // répétition : comptée une fois
            self::assertSame($run, $this->row('jobs', $jobId)->attempts_count);
            $this->act($agent, $ghost, 'start', [], 409);
            $this->expire($lease);
            if ($run < 3) {
                $this->retryNow($lease);
            }
        }
        self::assertSame('failed', $this->row('jobs', $jobId)->status);
        self::assertSame('WORKER_LOST', $this->row('job_attempts', $lease['attempt_id'])->error_code);
    }

    private function timedClaim(array $agent, int $wait): float
    {
        $start = hrtime(true);
        $this->agentPost($agent['token'], 'jobs/claim', $this->claimBody(['wait_seconds' => $wait]), 204);

        return (hrtime(true) - $start) / 1e9;
    }

    // ------------------------------------------------------------------ AC-04 claim

    public function test_ac04_concurrent_claims_create_a_single_attempt(): void
    {
        $agents = [];
        for ($i = 0; $i < 6; $i++) {
            $agents[] = $this->world->agent($this->a, name: "agent-{$i}");
        }
        for ($round = 0; $round < 5; $round++) {
            $job = $this->world->job($this->a);
            $results = Race::run(6, function (int $i) use ($agents): ?string {
                $identity = app(Enrollment::class)->authenticate($agents[$i]['token']);

                return app(JobClaimer::class)->claim($identity, ['diagnostic.ping'], ['diagnostic.ping.v1'], [1])['job_id'] ?? null;
            });
            self::assertSame([$job], array_values(array_filter($results)), json_encode($results));
            self::assertSame(1, $this->rows('job_attempts WHERE job_id = ? AND generation = 1', [$job]));
            self::assertSame(1, $this->rows('job_attempts WHERE job_id = ?', [$job]));
        }
    }

    public function test_pool_quota_is_exact_under_concurrency(): void
    {
        $pool = $this->world->pool($this->a, 'quota', 2);
        $agents = [];
        for ($i = 0; $i < 6; $i++) {
            $agents[] = $this->world->agent($this->a, $pool, "agent-{$i}");
            $this->world->job($this->a, $pool);
        }
        $results = Race::run(6, fn (int $i) => app(JobClaimer::class)->claim(app(Enrollment::class)->authenticate($agents[$i]['token']), ['diagnostic.ping'], ['diagnostic.ping.v1'], [1])['job_id'] ?? null);
        self::assertCount(2, array_unique(array_filter($results)), json_encode($results));
    }

    public function test_ac04_other_pool_other_tenant_and_incompatible_agents_get_nothing(): void
    {
        $b = $this->world->tenant('beta');
        $job = $this->world->job($this->a);
        $this->claim($this->world->agent($this->a, $this->world->pool($this->a, 'autre')), 204);
        $this->claim($this->world->agent($b), 204);
        $agent = $this->world->agent($this->a);
        foreach ([['job_types' => ['repository.scan']], ['capabilities' => []], ['supported_schema_versions' => [2]]] as $incompatible) {
            $this->agentPost($agent['token'], 'jobs/claim', $this->claimBody($incompatible), 204);
        }
        World::root()->update('UPDATE agent_pools SET enabled = false WHERE id = ?', [$this->a->poolId]);
        $this->claim($agent, 204);
        World::root()->update('UPDATE agent_pools SET enabled = true WHERE id = ?', [$this->a->poolId]);
        self::assertSame('pending', $this->row('jobs', $job)->status);
        self::assertSame($job, $this->claim($agent)['job_id']);
    }

    public function test_server_enforces_agent_capacity_and_priority(): void
    {
        $agent = $this->world->agent($this->a);
        $low = $this->world->job($this->a, priority: 0);
        $high = $this->world->job($this->a, priority: 50);
        $this->world->job($this->a, priority: -5);
        self::assertSame($high, $this->claim($agent)['job_id']);
        self::assertSame($low, $this->claim($agent)['job_id']);
        $this->agentPost($agent['token'], 'jobs/claim', $this->claimBody(['capacity' => 10]), 422);
        $this->claim($agent, 204);
    }

    // ------------------------------------------------------------------ AC-05 fencing

    public function test_ac05_recovery_after_agent_loss_fences_the_old_attempt(): void
    {
        [$one, $two] = [$this->world->agent($this->a, name: 'un'), $this->world->agent($this->a, name: 'deux')];
        $job = $this->world->job($this->a);
        $old = $this->claim($one);
        $this->act($one, $old, 'start');
        $artifact = $this->upload($one, $old, '{"SYNTHETIC":1}')->assertStatus(201)->json('artifact_id');
        self::assertSame('ready', $this->row('artifacts', $artifact)->state);

        $this->expire($old);
        self::assertSame('expired', $this->row('job_attempts', $old['attempt_id'])->status);
        self::assertSame('retry_wait', $this->row('jobs', $job)->status);
        $this->claim($two, 204);
        $this->retryNow($old);

        $new = $this->claim($two);
        self::assertSame([1, 2], [$old['generation'], $new['generation']]);
        self::assertNotSame($old['lease_token'], $new['lease_token']);

        // L'ancien agent est refusé partout, avant et après le succès du nouveau.
        foreach (['start' => [], 'heartbeat' => [], 'complete' => $this->pingResult($old), 'fail' => ['error_code' => 'NETWORK_TIMEOUT', 'retryable' => true]] as $verb => $body) {
            $this->act($one, $old, $verb, $body, 409)->assertJsonPath('code', 'LEASE_LOST');
        }
        $this->upload($one, $old, 'tardif')->assertStatus(409);
        // Jeton, génération ou tentative mélangés : refus.
        $this->act($one, $new, 'start', [], 409);
        $this->act($two, ['lease_token' => $old['lease_token']] + $new, 'start', [], 409);
        $this->act($two, ['generation' => 1] + $new, 'start', [], 409);
        $this->act($two, ['attempt_id' => $old['attempt_id']] + $new, 'start', [], 409);

        $this->act($two, $new, 'start');
        $this->act($two, $new, 'complete', $this->pingResult($new));
        $this->act($one, $old, 'complete', $this->pingResult($old), 409);
        self::assertSame('succeeded', $this->row('jobs', $job)->status);
        self::assertSame($new['attempt_id'], $this->row('jobs', $job)->current_attempt_id);

        self::assertSame('rejected', $this->row('artifacts', $artifact)->state);
        self::assertSame(1, app(ArtifactIntake::class)->purge());
        self::assertSame([], $this->storedFiles());
    }

    public function test_lease_is_lost_at_expiry_even_before_the_sweeper_runs(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'start');
        World::elapse($lease['attempt_id'], 91);
        $this->act($agent, $lease, 'heartbeat', [], 409);
        $this->act($agent, $lease, 'complete', $this->pingResult($lease), 409);
        self::assertSame('running', $this->row('job_attempts', $lease['attempt_id'])->status);
    }

    public function test_attempts_are_bounded_and_last_loss_fails_the_job(): void
    {
        $agent = $this->world->agent($this->a);
        $job = $this->world->job($this->a);
        foreach ([1, 2, 3] as $generation) {
            $lease = $this->claim($agent);
            self::assertSame($generation, $lease['generation']);
            $this->act($agent, $lease, 'start');
            $this->expire($lease);
            if ($generation < 3) {
                $this->retryNow($lease);
            }
        }
        self::assertSame('failed', $this->row('jobs', $job)->status);
        $this->claim($agent, 204);
    }

    public function test_other_tenant_and_other_agent_cannot_touch_a_lease(): void
    {
        $b = $this->world->tenant('beta');
        [$owner, $sibling, $foreign] = [$this->world->agent($this->a), $this->world->agent($this->a, name: 'voisin'), $this->world->agent($b)];
        $this->world->job($this->a);
        $lease = $this->claim($owner);
        foreach (['start' => [], 'heartbeat' => [], 'complete' => $this->pingResult($lease), 'fail' => ['error_code' => 'INVALID_INPUT', 'retryable' => false]] as $verb => $body) {
            $this->act($foreign, $lease, $verb, $body, 404);
            $this->act($sibling, $lease, $verb, $body, 409);
        }
        $this->upload($foreign, $lease, 'x')->assertStatus(404);
        self::assertSame('leased', $this->row('jobs', $lease['job_id'])->status);
    }

    public function test_concurrent_sweepers_and_heartbeat_keep_one_outcome(): void
    {
        $agent = $this->world->agent($this->a);
        for ($round = 0; $round < 4; $round++) {
            $job = $this->world->job($this->a);
            $lease = $this->claim($agent);
            World::elapse($lease['attempt_id'], 91);
            $results = Race::run(4, fn () => app(LeaseSweeper::class)->sweep());
            self::assertSame(1, array_sum($results), json_encode($results));
            self::assertSame('retry_wait', $this->row('jobs', $job)->status);
            self::assertSame(1, $this->rows("audit_logs WHERE action = 'jobs.lease_expired' AND resource_id = ?", [$job]));
        }
    }

    // ------------------------------------------------------------------ AC-06 heartbeat et annulation

    public function test_ac06_heartbeat_extends_until_the_hard_deadline_only(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'start');
        World::elapse($lease['attempt_id'], 60);
        $state = $this->act($agent, $lease, 'heartbeat', ['phase' => 'scanning', 'progress' => 40])->json();
        self::assertEqualsWithDelta(90, strtotime($state['lease_expires_at']) - strtotime($state['server_time']), 2);
        self::assertFalse($state['cancel_requested']);
        for ($i = 0; $i < 9; $i++) {
            World::elapse($lease['attempt_id'], 85);
            $state = $this->act($agent, $lease, 'heartbeat')->json();
            self::assertLessThanOrEqual(strtotime($state['hard_deadline_at']), strtotime($state['lease_expires_at']));
        }
        self::assertSame($state['hard_deadline_at'], $state['lease_expires_at']);
        World::elapse($lease['attempt_id'], 80);
        $this->act($agent, $lease, 'heartbeat', [], 409)->assertJsonPath('code', 'LEASE_LOST');
        $this->act($agent, $lease, 'complete', $this->pingResult($lease), 409);
    }

    public function test_ac06_cancellation_stops_without_reassignment(): void
    {
        $agent = $this->world->agent($this->a);
        $this->actingAs($this->a->owner);
        $cancel = fn (string $job) => $this->postJson($this->a->url("jobs/{$job}/cancel"), ['reason' => 'erreur de cible']);

        $pending = $this->world->job($this->a);
        $cancel($pending)->assertSuccessful();
        self::assertSame('cancelled', $this->row('jobs', $pending)->status);
        $this->claim($agent, 204);

        // Accusé de l'agent : seul CANCELLED est accepté, et le bail n'est plus prolongé.
        $job = $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'start');
        $this->act($agent, $lease, 'fail', ['error_code' => 'CANCELLED', 'retryable' => false], 409);
        $cancel($job)->assertSuccessful();
        World::elapse($lease['attempt_id'], 30);
        $state = $this->act($agent, $lease, 'heartbeat')->json();
        self::assertTrue($state['cancel_requested']);
        self::assertLessThanOrEqual(61, strtotime($state['lease_expires_at']) - strtotime($state['server_time']));
        $this->act($agent, $lease, 'complete', $this->pingResult($lease), 409)->assertJsonPath('code', 'CANCELLATION_REQUESTED');
        $this->upload($agent, $lease, 'x')->assertStatus(409);
        $this->act($agent, $lease, 'fail', ['error_code' => 'CANCELLED', 'retryable' => false])->assertJsonPath('job_status', 'cancelled');
        $this->act($agent, $lease, 'fail', ['error_code' => 'CANCELLED', 'retryable' => false])->assertJsonPath('job_status', 'cancelled');

        // Agent disparu après la demande : clôture à l'expiration, sans nouvelle tentative.
        $job = $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->world->in($this->a->id, fn () => app(JobCancellation::class)->request($job, 'arrêt demandé'));
        $this->expire($lease);
        self::assertSame('cancelled', $this->row('jobs', $job)->status);
        self::assertSame(0, app(LeaseSweeper::class)->promoteRetries());
        $this->claim($agent, 204);
        self::assertSame(1, $this->rows('job_attempts WHERE job_id = ?', [$job]));
    }

    // ------------------------------------------------------------------ AC-07 idempotence

    public function test_ac07_identical_complete_returns_the_same_receipt_and_a_different_one_conflicts(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'complete', $this->pingResult($lease), 409)->assertJsonPath('code', 'ATTEMPT_NOT_STARTED');
        $this->act($agent, $lease, 'start');
        $this->act($agent, $lease, 'start');
        $this->act($agent, $lease, 'complete', ['result' => ['schema_version' => 1, 'nonce' => $lease['parameters']['nonce'], 'extra' => 1], 'artifact_ids' => []], 422);
        $receipt = $this->act($agent, $lease, 'complete', $this->pingResult($lease))->getContent();
        World::root()->unprepared("SET session_replication_role = replica; UPDATE job_attempts SET lease_expires_at = lease_expires_at - interval '1 day'; SET session_replication_role = DEFAULT");
        $reordered = ['result' => array_reverse($this->pingResult($lease)['result'], true), 'artifact_ids' => []];
        self::assertSame($receipt, $this->act($agent, $lease, 'complete', $reordered)->getContent());
        $this->act($agent, $lease, 'complete', ['result' => ['schema_version' => 1, 'nonce' => 'SYNTHETIC_autre_contenu'], 'artifact_ids' => []], 409)->assertJsonPath('code', 'RESULT_CONFLICT');
        $this->act($agent, ['lease_token' => 'lse_'.str_repeat('A', 43)] + $lease, 'complete', $this->pingResult($lease), 409)->assertJsonPath('code', 'LEASE_LOST');
        self::assertSame(1, $this->rows("outbox_events WHERE event_type = 'job.succeeded'"));
        self::assertSame(1, $this->rows("audit_logs WHERE action = 'jobs.completed'"));
    }

    public function test_ac07_concurrent_completes_have_one_effect(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'start');
        $results = Race::run(5, function () use ($agent, $lease): string {
            $proof = new LeaseProof(app(Enrollment::class)->authenticate($agent['token']), $lease['job_id'], $lease['attempt_id'], 1, $lease['lease_token']);

            return json_encode(app(AttemptProtocol::class)->complete($proof, (object) $this->pingResult($lease)['result'], []));
        });
        self::assertCount(1, array_unique($results), json_encode($results));
        self::assertStringNotContainsString('error', $results[0]);
        self::assertSame(1, $this->rows('outbox_events'));
    }

    public function test_ac07_ac18_outbox_survives_queue_loss_with_a_single_effect(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'start');
        $this->act($agent, $lease, 'complete', $this->pingResult($lease));
        $effect = fn (): int => $this->rows("audit_logs WHERE action = 'job.succeeded.published'");
        $due = fn () => World::root()->update('UPDATE outbox_events SET available_at = clock_timestamp()');

        // Redis injoignable : la distribution échoue sans erreur globale et l'événement reste à publier.
        $this->withDeadRedis(fn () => self::assertSame(0, app(Outbox::class)->dispatchDue()));
        self::assertSame([0, 1], [$effect(), $this->rows('outbox_events WHERE published_at IS NULL')]);

        // Message accepté par Redis puis perdu : réémission après délai, jamais avant.
        Queue::fake();
        $due();
        self::assertSame(1, app(Outbox::class)->dispatchDue());
        self::assertSame(0, app(Outbox::class)->dispatchDue());
        $due();
        self::assertSame(1, app(Outbox::class)->dispatchDue());
        Queue::assertPushed(PublishOutboxEvent::class, 2);

        // Livraison au moins une fois, effet unique.
        $event = World::root()->selectOne('SELECT id FROM outbox_events')->id;
        $results = Race::run(4, fn () => app(Outbox::class)->publish($this->a->id, $event));
        self::assertSame(1, count(array_filter($results)), json_encode($results));
        self::assertSame(1, $effect());
        $due();
        self::assertSame(0, app(Outbox::class)->dispatchDue());
    }

    private function withDeadRedis(\Closure $callback): void
    {
        $before = config('database.redis.default');
        $queue = config('queue.default');
        config(['queue.default' => 'redis', 'database.redis.default' => ['host' => '127.0.0.1', 'port' => 1, 'url' => null] + $before]);
        $reset = function (): void {
            foreach (['redis', 'queue', 'queue.connection', 'cache', 'cache.store'] as $name) {
                $this->app->forgetInstance($name);
            }
            Facade::clearResolvedInstances();
        };
        $reset();
        try {
            $failed = false;
            try {
                Redis::connection()->command('ping');
            } catch (\Throwable) {
                $failed = true;
            }
            self::assertTrue($failed, 'témoin : Redis doit être injoignable');
            $callback();
        } finally {
            config(['queue.default' => $queue, 'database.redis.default' => $before]);
            $reset();
        }
    }

    public function test_ac18_agent_protocol_works_without_redis(): void
    {
        $agent = $this->world->agent($this->a);
        $job = $this->world->job($this->a);
        $this->withDeadRedis(function () use ($agent, $job): void {
            $this->agentPost($agent['token'], 'heartbeat', ['version' => '0.1.0', 'capabilities' => ['diagnostic.ping.v1'], 'capacity' => 2, 'active_attempts' => []]);
            $lease = $this->claim($agent);
            $this->act($agent, $lease, 'start');
            $this->act($agent, $lease, 'heartbeat');
            $this->upload($agent, $lease, 'SYNTHETIC')->assertStatus(201);
            $this->expire($lease);
            $this->retryNow($lease);
            $lease = $this->claim($agent);
            $this->act($agent, $lease, 'start');
            $this->act($agent, $lease, 'complete', $this->pingResult($lease));
            self::assertSame('succeeded', $this->row('jobs', $job)->status);
        });
    }

    // ------------------------------------------------------------------ artefacts

    public function test_artifacts_are_verified_idempotent_and_bound_to_the_attempt(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->upload($agent, $lease, 'avant start')->assertStatus(409);
        $this->act($agent, $lease, 'start');
        $id = $this->upload($agent, $lease, 'contenu')->assertStatus(201)->json('artifact_id');
        self::assertSame($id, $this->upload($agent, $lease, 'contenu')->assertStatus(200)->json('artifact_id'));
        $this->upload($agent, $lease, 'différent')->assertStatus(409)->assertJsonPath('code', 'ARTIFACT_CONFLICT');
        $this->upload($agent, $lease, 'altéré', 'b.json', ['X-Content-SHA256' => hash('sha256', 'autre')])->assertStatus(422)->assertJsonPath('code', 'DIGEST_MISMATCH');
        $this->upload($agent, $lease, 'trop long', 'c.json', ['X-Content-Size' => '3'])->assertStatus(413);
        $this->upload($agent, $lease, 'x', 'd.json', ['X-Content-Size' => '20971521'])->assertStatus(413);
        $this->upload($agent, $lease, 'x', '..%2f..%2fetc')->assertStatus(404);

        $this->act($agent, $lease, 'complete', ['artifact_ids' => [(string) Str::uuid7()]] + $this->pingResult($lease), 422)->assertJsonPath('code', 'ARTIFACT_INVALID');
        $this->act($agent, $lease, 'complete', ['artifact_ids' => [$id]] + $this->pingResult($lease));
        self::assertSame('ready', $this->row('artifacts', $id)->state);
        self::assertSame(1, $this->rows("artifacts WHERE state = 'ready'"));
        app(ArtifactIntake::class)->purge();
        self::assertCount(1, $this->storedFiles());
        self::assertSame(0600, fileperms($this->storedFiles()[0]) & 0777);
        array_map(unlink(...), $this->storedFiles());
    }

    public function test_parallel_uploads_of_one_key_publish_one_artifact(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'start');
        $results = Race::run(4, function (int $i) use ($agent, $lease): string {
            $proof = new LeaseProof(app(Enrollment::class)->authenticate($agent['token']), $lease['job_id'], $lease['attempt_id'], 1, $lease['lease_token']);
            $content = str_repeat($i < 2 ? 'a' : 'b', 500_000);
            $stream = fopen('php://temp', 'r+');
            fwrite($stream, $content);
            rewind($stream);

            return app(ArtifactIntake::class)->store($proof, 'rapport', hash('sha256', $content), 500_000, $stream)['artifact_id'];
        });
        $ids = array_filter($results, fn (string $r) => ! str_starts_with($r, 'error:'));
        self::assertCount(1, array_unique($ids), json_encode($results));
        self::assertEmpty(array_diff(array_diff($results, $ids), ['error:ARTIFACT_CONFLICT']), json_encode($results));
        self::assertSame(1, $this->rows("artifacts WHERE state = 'ready'"));
        array_map(unlink(...), $this->storedFiles());
    }

    public function test_ac18_lease_lost_during_upload_leaves_only_purgeable_data(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'start');
        $proof = new LeaseProof(app(Enrollment::class)->authenticate($agent['token']), $lease['job_id'], $lease['attempt_id'], 1, $lease['lease_token']);
        // Le bail expire exactement pendant la réception du flux.
        stream_wrapper_register('expiring', ExpiringStream::class);
        ExpiringStream::$onRead = fn () => World::elapse($lease['attempt_id'], 91);
        try {
            app(ArtifactIntake::class)->store($proof, 'rapport', hash('sha256', 'SYNTHETIC'), 9, fopen('expiring://x', 'r'));
            self::fail('La publication aurait dû être refusée.');
        } catch (Problem $e) {
            self::assertSame('LEASE_LOST', $e->problemCode);
        } finally {
            stream_wrapper_unregister('expiring');
        }
        // Rien n'attend la purge : l'objet est supprimé et sa place rendue dès le refus.
        self::assertSame([], $this->storedFiles());
        self::assertSame(1, $this->rows("artifacts WHERE state = 'expired'"));
        self::assertSame(1, $this->rows('organization_storage WHERE used_bytes = 0'));
        self::assertSame(1, app(LeaseSweeper::class)->sweep());
    }

    /** Serveur tué pendant la réception : aucun nettoyage n'a pu s'exécuter, seules les tâches planifiées rattrapent. */
    public function test_ac18_server_killed_during_upload_leaves_only_purgeable_data(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'start');
        $proof = new LeaseProof(app(Enrollment::class)->authenticate($agent['token']), $lease['job_id'], $lease['attempt_id'], 1, $lease['lease_token']);
        stream_wrapper_register('expiring', ExpiringStream::class);
        ExpiringStream::$onRead = fn () => posix_kill((int) getmypid(), SIGKILL);
        try {
            self::assertSame([null], Race::run(1, fn () => app(ArtifactIntake::class)->store($proof, 'rapport', hash('sha256', 'SYNTHETIC'), 9, fopen('expiring://x', 'r'))));
        } finally {
            stream_wrapper_unregister('expiring');
        }
        self::assertSame(1, $this->rows("artifacts WHERE state = 'staged'"));
        self::assertCount(1, $this->storedFiles());
        self::assertSame(1, $this->rows('organization_storage WHERE used_bytes = 9'));
        World::elapse($lease['attempt_id'], 91);
        self::assertSame(1, app(LeaseSweeper::class)->sweep());
        self::assertSame(1, app(ArtifactIntake::class)->purge());
        self::assertSame([], $this->storedFiles());
        self::assertSame(1, $this->rows("artifacts WHERE state = 'expired'"));
        self::assertSame(1, $this->rows('organization_storage WHERE used_bytes = 0'));
    }

    // ------------------------------------------------------------------ erreurs et machine d'états

    /** @return iterable<string, array{string, bool, string}> */
    public static function errors(): iterable
    {
        foreach (['NETWORK_TIMEOUT', 'UPSTREAM_429', 'UPSTREAM_5XX', 'TRANSIENT_STORAGE'] as $code) {
            yield $code => [$code, true, 'retry_wait'];
        }
        yield 'retry refusé par l\'agent' => ['NETWORK_TIMEOUT', false, 'failed'];
        foreach (['AUTH_INVALID', 'TARGET_FORBIDDEN', 'LOCAL_POLICY_DENIED', 'SCHEMA_UNSUPPORTED', 'SCANNER_INCOMPATIBLE', 'LIMIT_EXCEEDED', 'INVALID_INPUT', 'KNOWLEDGE_MISSING'] as $code) {
            yield $code => [$code, true, 'failed'];
        }
    }

    #[DataProvider('errors')]
    public function test_server_decides_retries(string $code, bool $retryable, string $expected): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $this->act($agent, $lease, 'fail', ['error_code' => $code, 'retryable' => $retryable])->assertJsonPath('job_status', $expected);
        $this->act($agent, $lease, 'fail', ['error_code' => $code, 'retryable' => $retryable])->assertJsonPath('job_status', $expected);
        self::assertSame(1, $this->rows("audit_logs WHERE action = 'jobs.attempt_failed'"));
    }

    public function test_secrets_in_agent_details_are_redacted(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $lease = $this->claim($agent);
        $canary = 'glpat-SYNTHETICcanary1234567';
        $this->act($agent, $lease, 'fail', ['error_code' => 'AUTH_INVALID', 'retryable' => false, 'safe_detail' => "GET https://u:{$canary}@git.example/x Authorization: Bearer {$canary}"]);
        $detail = $this->row('job_attempts', $lease['attempt_id'])->error_detail;
        self::assertStringNotContainsString('canary', $detail);
        self::assertNotSame('', $detail);
    }

    public function test_database_refuses_illegal_transitions(): void
    {
        $agent = $this->world->agent($this->a);
        $job = $this->world->job($this->a);
        $refused = function (string $sql, array $bindings): void {
            try {
                World::root()->update($sql, $bindings);
                self::fail("Transition acceptée : {$sql}");
            } catch (QueryException $e) {
                self::assertSame('23514', $e->getCode(), $e->getMessage());
            }
        };
        $refused("UPDATE jobs SET status = 'succeeded' WHERE id = ?", [$job]);
        $lease = $this->claim($agent);
        $refused('UPDATE jobs SET lease_generation = 9 WHERE id = ?', [$job]);
        $refused("UPDATE jobs SET parameters = '{}' WHERE id = ?", [$job]);
        $refused("UPDATE job_attempts SET hard_deadline_at = hard_deadline_at + interval '1 hour' WHERE id = ?", [$lease['attempt_id']]);
        $refused("UPDATE job_attempts SET status = 'succeeded' WHERE id = ?", [$lease['attempt_id']]);
        $this->act($agent, $lease, 'start');
        $this->act($agent, $lease, 'complete', $this->pingResult($lease));
        $refused("UPDATE jobs SET status = 'pending' WHERE id = ?", [$job]);
        $refused("UPDATE job_attempts SET status = 'running' WHERE id = ?", [$lease['attempt_id']]);
    }
}

/** Flux qui déclenche un événement pendant sa lecture. */
final class ExpiringStream
{
    public static ?\Closure $onRead = null;

    /** @var resource|null */
    public $context;

    private bool $done = false;

    public function stream_open(): bool
    {
        return true;
    }

    public function stream_read(): string
    {
        if ($this->done) {
            return '';
        }
        $this->done = true;
        (self::$onRead)();

        return 'SYNTHETIC';
    }

    public function stream_eof(): bool
    {
        return $this->done;
    }

    /** @return array<string, int> */
    public function stream_stat(): array
    {
        return [];
    }
}
