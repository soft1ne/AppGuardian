<?php

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Inventory\ConnectionRegistry;
use App\Infrastructure\Persistence\Outbox;
use Illuminate\Support\Facades\DB;
use Illuminate\Testing\TestResponse;

/** Joue le rôle d'un agent qui analyse un dépôt, par la vraie API. Données SYNTHETIC. */
trait RunsScans
{
    private const array TOOLS = ['git.fetch.v1', 'trivy.fs.v1', 'syft.dir.v1', 'gitleaks.dir.v1'];

    /** Connexion vérifiée, un dépôt rattaché et un agent qui annonce la connexion. */
    protected function repository(Tenant $t, string $key = '42', ?string $poolId = null): Repository
    {
        $id = $this->world->in($t->id, function () use ($t, $key, $poolId): array {
            $registry = app(ConnectionRegistry::class);
            $connection = $registry->declare("gitlab-{$key}", $poolId ?? $t->poolId, 'gitlab', 'https://gitlab.synthetic.test')->id;
            DB::update("UPDATE connections SET status = 'verified', last_verified_at = clock_timestamp(), verification = ?::jsonb WHERE id = ?", [json_encode(array_diff_key(self::verification($key), ['schema_version' => 0, 'provider' => 0])), $connection]);

            return [$connection, $registry->link($t->applicationId, $connection, $key, 'backend', null)->id];
        });
        $agent = $this->world->agent($t, $poolId, "agent-{$key}", [...self::TOOLS, "connection.{$id[0]}", 'diagnostic.ping.v1']);

        return new Repository($t, $id[0], $id[1], $agent);
    }

    protected static function verification(string $key = '42', array $override = []): array
    {
        return $override + [
            'schema_version' => 1, 'provider' => 'gitlab', 'host' => 'gitlab.synthetic.test', 'provider_version' => '18.0.0', 'token' => ['scopes' => ['read_api', 'read_repository'], 'expires_at' => null, 'write_access' => 'none'],
            'projects' => [['project_key' => $key, 'path' => "synthetic/projet-{$key}", 'default_branch' => 'main']], 'patterns' => ['equipe/**'], 'warnings' => [],
        ];
    }

    /** Demande une analyse et la confie à l'agent ; la tentative est démarrée. */
    protected function begin(Repository $r, ?string $ref = null, ?string $applicationId = null): array
    {
        $application = $applicationId ?? $r->tenant->applicationId;
        $scan = $this->actingAs($r->tenant->owner)->postJson($r->tenant->url("applications/{$application}/scans"), ['resource_id' => $r->resourceId] + ($ref === null ? [] : ['ref' => $ref]))->assertStatus(202)->json('data');
        $lease = $this->claimScan($r);
        self::assertSame($scan['job_id'], $lease['job_id']);

        return ['scan' => $scan['id']] + $lease;
    }

    /** L'agent prend l'analyse en attente, demandée par une personne ou par le serveur. */
    protected function claimScan(Repository $r): array
    {
        $lease = $this->agentPost($r->agent['token'], 'jobs/claim', [
            'capacity' => 1, 'job_types' => ['repository.scan', 'connection.verify'], 'capabilities' => [...self::TOOLS, "connection.{$r->connectionId}"], 'supported_schema_versions' => [1], 'wait_seconds' => 0,
        ])->json();
        $this->attempt($r, $lease, 'start');

        return ['agent' => $r->agent] + $lease;
    }

    protected function attempt(Repository $r, array $lease, string $verb, array $body = [], int $expected = 200): TestResponse
    {
        return $this->agentPost($r->agent['token'], "jobs/{$lease['job_id']}/attempts/{$lease['attempt_id']}/{$verb}", $body + ['generation' => $lease['generation'], 'lease_token' => $lease['lease_token']], $expected);
    }

    protected function send(array $lease, string $key, string $content, int $expected = 201): ?string
    {
        $this->app->forgetScopedInstances();

        return $this->call('PUT', "/api/v1/agents/jobs/{$lease['job_id']}/attempts/{$lease['attempt_id']}/artifacts/{$key}", [], [], [], $this->transformHeadersToServerVars([
            'Authorization' => "Bearer {$lease['agent']['token']}", 'Content-Type' => 'application/octet-stream', 'Accept' => 'application/json', 'X-Content-SHA256' => hash('sha256', $content),
            'X-Content-Size' => (string) strlen($content), 'X-Lease-Generation' => (string) $lease['generation'], 'X-Lease-Token' => $lease['lease_token'],
        ]), $content)->assertStatus($expected)->json('artifact_id');
    }

    /** Envoie les artefacts et termine la mission, sans enregistrer le résultat (l'outbox n'est pas traitée). */
    protected function finish(Repository $r, array $lease, Report $report): void
    {
        $inventory = $this->send($lease, 'inventory.ndjson', $report->inventory());
        $sbom = $report->sbom === null ? null : $this->send($lease, 'sbom.cdx.json', $report->sbom);
        $this->attempt($r, $lease, 'complete', ['result' => $report->result($inventory, $sbom, $lease['parameters']['locator']['ref']), 'artifact_ids' => array_values(array_filter([$inventory, $sbom]))]);
    }

    /** Traite les événements en attente d'une organisation, comme le ferait un worker. */
    protected function ingest(Tenant $t, ?string $jobId = null): void
    {
        foreach (World::root()->select('SELECT id, payload FROM outbox_events WHERE organization_id = ? AND published_at IS NULL ORDER BY created_at', [$t->id]) as $event) {
            if ($jobId === null || json_decode($event->payload)->job_id === $jobId) {
                app()->forgetScopedInstances();
                app(Outbox::class)->publish($t->id, $event->id);
            }
        }
    }

    /** Analyse complète, de la demande à l'enregistrement. */
    protected function scan(Repository $r, Report $report, ?string $ref = null): object
    {
        $lease = $this->begin($r, $ref);
        $this->finish($r, $lease, $report);
        $this->ingest($r->tenant);

        return World::root()->selectOne('SELECT * FROM scans WHERE id = ?', [$lease['scan']]);
    }
}
