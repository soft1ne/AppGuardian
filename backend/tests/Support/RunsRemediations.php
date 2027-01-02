<?php

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Agents\AgentPool;
use App\Domain\Identity\User;
use App\Domain\Remediation\Followup;
use Illuminate\Testing\TestResponse;

/** Joue l'agent qui corrige et le publicateur, par la vraie API. Données SYNTHETIC. */
trait RunsRemediations
{
    use RunsEvaluations;

    private const array FIX = ['remediation.resolve' => ['deps.npm.v1', 'deps.composer.v1'], 'remediation.verify' => ['deps.verify.v1', 'trivy.fs.v1'], 'change.publish' => ['git.publish.v1'], 'change.observe' => ['git.observe.v1']];

    /** Dépôt analysé qui porte une faille corrigeable, et action du plan correspondante. */
    protected function vulnerable(Tenant $t, string $key = '42', array $override = []): array
    {
        $r = $this->repository($t, $key);
        $this->scan($r, Report::make()->library('lodash')->cve('CVE-2026-0001', override: $override));
        $this->refresh($t);
        $fixer = $this->world->agent($t, null, "correcteur-{$key}", [...array_merge(...array_values(array_diff_key(self::FIX, ['change.publish' => 0]))), "connection.{$r->connectionId}"]);

        return [$r, self::actionNamed($this->plan($t), 'upgrade_package', 'lodash')['id'], $fixer];
    }

    protected function prepare(Repository $r, string $action, ?User $as = null, int $expected = 202): TestResponse
    {
        return $this->actingAs($as ?? $r->tenant->owner)->postJson($r->tenant->url("maintenance-actions/{$action}/remediations"), ['resource_id' => $r->resourceId])->assertStatus($expected);
    }

    /** @return array<string, mixed> */
    protected function remediation(Tenant $t, string $id, ?User $as = null): array
    {
        $this->app->forgetScopedInstances();

        return $this->actingAs($as ?? $t->owner)->getJson($t->url("remediations/{$id}"))->assertOk()->json('data');
    }

    protected function take(Repository $r, array $agent, string $type): array
    {
        $lease = $this->agentPost($agent['token'], 'jobs/claim', ['capacity' => 1, 'job_types' => [$type], 'capabilities' => [...self::FIX[$type], "connection.{$r->connectionId}"], 'supported_schema_versions' => [1], 'wait_seconds' => 0])->json();
        self::assertSame($type, $lease['type']);
        $as = new Repository($r->tenant, $r->connectionId, $r->resourceId, $agent);
        $this->attempt($as, $lease, 'start');

        return ['agent' => $agent, 'as' => $as] + $lease;
    }

    protected function done(array $lease, array $result, array $artifacts = [], int $expected = 200): TestResponse
    {
        $response = $this->attempt($lease['as'], $lease, 'complete', ['result' => $result, 'artifact_ids' => $artifacts], $expected);
        $this->ingest($lease['as']->tenant);

        return $response;
    }

    protected function failed(array $lease, string $code, bool $retryable = false): void
    {
        $this->attempt($lease['as'], $lease, 'fail', ['error_code' => $code, 'retryable' => $retryable]);
        $this->ingest($lease['as']->tenant);
    }

    protected static function changes(array $override = []): array
    {
        return $override + ['changed' => [['name' => 'lodash', 'from' => '1.0.0', 'to' => '1.0.1']], 'added' => [], 'removed' => [], 'install_scripts' => []];
    }

    protected function resolveWith(Repository $r, array $agent, array $changes = [], string $commit = Report::COMMIT): array
    {
        $lease = $this->take($r, $agent, 'remediation.resolve');
        $set = $this->send($lease, 'change-set.json', '{"SYNTHETIC":"'.$lease['parameters']['revision'].'"}');
        $patch = $this->send($lease, 'correctif.diff', "--- a/package.json\n+++ b/package.json\n@@ -1 +1 @@\n-SYNTHETIC 1.0.0\n+SYNTHETIC 1.0.1\n");
        $this->done($lease, ['schema_version' => 1, 'outcome' => 'proposed', 'reason' => null, 'subject' => null, 'direct' => true, 'base_commit' => $commit, 'warnings' => [], 'proposal' => [
            'change_set_artifact_id' => $set, 'patch_artifact_id' => $patch, 'content_digest' => hash('sha256', 'contenu'), 'changes' => self::changes($changes),
            'files' => [['path' => 'package-lock.json', 'sha256_before' => hash('sha256', 'a'), 'sha256_after' => hash('sha256', 'b')]],
        ]], [$set, $patch]);

        return $lease;
    }

    protected static function facts(array $override = []): array
    {
        $v = fn (string $id) => ['id' => $id, 'severity' => 'high', 'package' => 'lodash', 'version' => '1.0.0'];

        return $override + [
            'schema_version' => 1, 'base_commit' => Report::COMMIT, 'base_is_current' => true, 'content_digest' => hash('sha256', 'contenu'), 'violations' => [], 'target_reached' => true, 'changes' => self::changes(), 'warnings' => [],
            'analysis' => ['state' => 'complete', 'scanner_version' => '0.77.0', 'knowledge' => ['bundle_id' => 'synthetic-db', 'updated_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 3600), 'stale' => false]],
            'vulnerabilities' => ['before' => 1, 'after' => 0, 'fixed' => [$v('CVE-2026-0001')], 'remaining' => [], 'introduced' => []],
            'repository' => ['target_protected' => true, 'branch_effects' => []],
        ];
    }

    /** Correction préparée et vérifiée. */
    protected function verifiedRemediation(Repository $r, string $action, array $agent, array $facts = [], array $changes = [], ?User $as = null): array
    {
        $id = $this->prepare($r, $action, $as)->json('data.id');
        $this->resolveWith($r, $agent, $changes);
        $this->done($this->take($r, $agent, 'remediation.verify'), self::facts($facts + ($changes === [] ? [] : ['changes' => self::changes($changes)])));

        return $this->remediation($r->tenant, $id);
    }

    protected function decide(Tenant $t, array $m, User $as, string $decision = 'approved', int $expected = 200): TestResponse
    {
        $this->app->forgetScopedInstances();

        return $this->actingAs($as)->postJson($t->url("remediations/{$m['id']}/approve"), ['expected_revision' => $m['revision'], 'context_digest' => $m['context_digest'], 'decision' => $decision])->assertStatus($expected);
    }

    protected function publishRemediation(Tenant $t, array $m, int $expected = 202, ?User $as = null): TestResponse
    {
        $this->app->forgetScopedInstances();

        return $this->actingAs($as ?? $t->owner)->postJson($t->url("remediations/{$m['id']}/publish"), ['expected_revision' => $m['revision'], 'context_digest' => $m['context_digest']])->assertStatus($expected);
    }

    /** Pool réservé, publicateur en ligne et dépôt autorisé. */
    protected function publisher(Repository $r, array $setting = []): array
    {
        $t = $r->tenant;
        $pool = $this->world->in($t->id, fn () => AgentPool::create(['zone_id' => $t->zoneId, 'name' => 'publication', 'allowed_job_types' => ['change.publish']])->id);
        $capabilities = ['git.publish.v1', "connection.{$r->connectionId}"];
        $agent = $this->world->agent($t, $pool, 'publicateur', $capabilities);
        $this->agentPost($agent['token'], 'heartbeat', ['version' => 'test', 'capabilities' => $capabilities, 'capacity' => 1, 'active_attempts' => []]);
        $this->app->forgetScopedInstances();
        $this->actingAs($t->owner)->putJson($t->url("resources/{$r->resourceId}/publication"), $setting + ['mode' => 'draft', 'opening_effect' => 'none', 'pool_id' => $pool, 'accept_unprotected_target' => false])->assertOk();

        return $agent;
    }

    protected function followup(): void
    {
        $this->app->forgetScopedInstances();
        app(Followup::class)->run();
    }

    protected static function receipt(string $commit = 'c', string $outcome = 'created'): array
    {
        return ['schema_version' => 1, 'outcome' => $outcome, 'branch' => 'appguardian/lodash-1-0-1-synthetic-r1', 'commit' => str_repeat($commit, 40), 'number' => 7, 'target_moved' => false];
    }

    protected static function seen(?string $state = 'open', ?string $commit = 'c', array $request = []): array
    {
        $sha = $commit === null ? null : str_repeat($commit, 40);

        return ['schema_version' => 1, 'branch' => 'appguardian/lodash-1-0-1-synthetic-r1', 'branch_commit' => $sha, 'request' => $state === null ? null : $request + [
            'number' => 7, 'state' => $state, 'draft' => true, 'commit' => $sha, 'merge_commit' => $state === 'merged' ? str_repeat('e', 40) : null, 'merged_at' => $state === 'merged' ? gmdate('Y-m-d\TH:i:s\Z', time() - 60) : null,
        ]];
    }

    /** Relit l'hôte Git maintenant, comme à l'échéance prévue. */
    protected function observeNow(Repository $r, array $agent, array $seen): void
    {
        World::root()->update('UPDATE remediations SET next_observe_at = clock_timestamp() WHERE next_observe_at IS NOT NULL');
        $this->followup();
        $this->done($this->take($r, $agent, 'change.observe'), $seen);
    }
}
