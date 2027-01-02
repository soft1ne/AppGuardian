<?php

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Maintenance\Refresh;
use Illuminate\Support\Str;
use Illuminate\Testing\TestResponse;

/** Joue les rôles de la CI et de l'agent qui lit les SBOM, par la vraie API. Données SYNTHETIC. */
trait RunsEvaluations
{
    use RunsScans;

    protected static function digest(string $seed): string
    {
        return 'sha256:'.hash('sha256', $seed);
    }

    /** @param list<string> $abilities */
    protected function ciToken(Tenant $t, array $abilities = ['sbom.write', 'deployment.write'], ?string $applicationId = null): string
    {
        return $this->actingAs($t->owner)->postJson($t->url('machine-tokens'), ['name' => 'ci', 'application_id' => $applicationId ?? $t->applicationId, 'pool_id' => $t->poolId, 'abilities' => $abilities])->assertCreated()->json('data.token');
    }

    protected function environment(Tenant $t, string $kind = 'prod', ?string $slug = null): string
    {
        return $this->actingAs($t->owner)->postJson($t->url("applications/{$t->applicationId}/environments"), ['slug' => $slug ?? $kind, 'kind' => $kind, 'zone_id' => $t->zoneId])->assertCreated()->json('data.id');
    }

    protected function importSbom(string $token, string $digest, string $content = Report::SBOM, int $expected = 202, array $query = [], array $headers = []): TestResponse
    {
        return $this->call('POST', '/api/v1/ci/sboms?'.http_build_query($query + ['image' => 'registre.synthetic.test/api', 'digest' => $digest]), [], [], [], $this->transformHeadersToServerVars($headers + [
            'Authorization' => "Bearer {$token}", 'Content-Type' => 'application/octet-stream', 'Accept' => 'application/json', 'X-Content-SHA256' => hash('sha256', $content), 'X-Content-Size' => (string) strlen($content),
        ]), $content)->assertStatus($expected);
    }

    /** @param list<array<string, mixed>> $resources */
    protected function attest(string $token, string $environment, array $resources, int $expected = 201, array $body = [], ?string $key = null): TestResponse
    {
        return $this->postJson('/api/v1/ci/deployments', $body + ['environment' => $environment, 'resources' => $resources], ['Authorization' => "Bearer {$token}", 'Idempotency-Key' => $key ?? (string) Str::uuid7()])->assertStatus($expected);
    }

    /** @param list<array<string, mixed>> $resources */
    protected function declareDeployment(Tenant $t, string $environmentId, array $resources, int $expected = 201, array $body = []): TestResponse
    {
        return $this->actingAs($t->owner)->postJson($t->url("applications/{$t->applicationId}/deployments"), $body + ['environment_id' => $environmentId, 'resources' => $resources])->assertStatus($expected);
    }

    /** @return array{agent_id: string, token: string} */
    protected function evaluator(Tenant $t, ?string $knowledge = null): array
    {
        $agent = $this->world->agent($t, null, 'evaluateur-'.bin2hex(random_bytes(3)), ['trivy.sbom.v1']);
        $this->beat($agent['token'], $knowledge ?? gmdate('Y-m-d\TH:i:s\Z', time() - 3600));

        return $agent;
    }

    protected function beat(string $token, string $knowledge, string $bundle = 'synthetic-db'): TestResponse
    {
        return $this->agentPost($token, 'heartbeat', ['version' => 'test', 'capabilities' => ['trivy.sbom.v1'], 'capacity' => 1, 'active_attempts' => [], 'bundle_version' => $bundle, 'knowledge_updated_at' => $knowledge]);
    }

    /** Prend la prochaine SBOM en attente et la démarre. */
    protected function beginEvaluation(array $agent, int $expected = 200): array
    {
        $lease = $this->agentPost($agent['token'], 'jobs/claim', ['capacity' => 1, 'job_types' => ['sbom.rescan'], 'capabilities' => ['trivy.sbom.v1'], 'supported_schema_versions' => [1, 2], 'wait_seconds' => 0], $expected)->json() ?? [];
        if ($lease !== []) {
            $this->agentPost($agent['token'], "jobs/{$lease['job_id']}/attempts/{$lease['attempt_id']}/start", ['generation' => $lease['generation'], 'lease_token' => $lease['lease_token']]);
        }

        return ['agent' => $agent] + $lease;
    }

    protected function evaluate(Tenant $t, array $agent, SbomReport $report): object
    {
        $lease = $this->beginEvaluation($agent);
        $inventory = $this->send($lease, 'inventory.ndjson', $report->inventory());
        $this->agentPost($agent['token'], "jobs/{$lease['job_id']}/attempts/{$lease['attempt_id']}/complete", [
            'generation' => $lease['generation'], 'lease_token' => $lease['lease_token'], 'result' => $report->result($lease['parameters']['sbom_sha256'], $inventory), 'artifact_ids' => [$inventory],
        ]);
        $this->ingest($t);
        $this->refresh($t);

        return World::root()->selectOne('SELECT * FROM evaluations WHERE job_id = ?', [$lease['job_id']]);
    }

    protected function refresh(Tenant $t, ?string $applicationId = null): void
    {
        app()->forgetScopedInstances();
        $this->world->in($t->id, fn () => app(Refresh::class)->run($applicationId ?? $t->applicationId));
    }

    /** @return array<string, mixed> */
    protected function plan(Tenant $t): array
    {
        return $this->actingAs($t->owner)->getJson($t->url("applications/{$t->applicationId}/maintenance"))->assertOk()->json('data');
    }

    /** @return ?array<string, mixed> */
    protected static function actionNamed(array $plan, string $kind, ?string $name = null, string $list = 'actions'): ?array
    {
        return array_find($plan[$list], fn (array $a) => $a['kind'] === $kind && ($name === null || ($a['target']['name'] ?? null) === $name));
    }
}
