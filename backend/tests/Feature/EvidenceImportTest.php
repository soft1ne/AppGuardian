<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Jobs\ArtifactIntake;
use Illuminate\Support\Str;
use Tests\Support\Report;
use Tests\Support\RunsEvaluations;
use Tests\Support\SbomReport;
use Tests\Support\World;
use Tests\TestCase;

/** ADR-034 : une CI remet une SBOM et annonce un déploiement ; elle ne peut rien d'autre. */
final class EvidenceImportTest extends TestCase
{
    use RunsEvaluations;

    public function test_import_is_stored_untouched_read_by_an_agent_then_accepted(): void
    {
        $t = $this->world->tenant('alpha');
        $agent = $this->evaluator($t);
        $digest = self::digest('v1');
        $import = $this->importSbom($this->ciToken($t), $digest, query: ['commit' => str_repeat('a', 40), 'pipeline' => '123'])->assertJsonPath('data.status', 'received')->assertJsonPath('data.evaluation', null)->json('data');

        $lease = $this->beginEvaluation($agent);
        $headers = ['Authorization' => "Bearer {$agent['token']}", 'X-Lease-Generation' => (string) $lease['generation'], 'X-Lease-Token' => $lease['lease_token']];
        $url = "/api/v1/agents/jobs/{$lease['job_id']}/attempts/{$lease['attempt_id']}/inputs/{$lease['parameters']['sbom_artifact_id']}";
        self::assertSame(Report::SBOM, $this->get($url, $headers)->assertOk()->assertHeader('X-Content-SHA256', hash('sha256', Report::SBOM))->streamedContent());
        // Bail faux, autre artefact, autre agent : rien.
        $this->getJson($url, ['X-Lease-Token' => str_repeat('x', 43)] + $headers)->assertStatus(409);
        $this->getJson(str_replace($lease['parameters']['sbom_artifact_id'], (string) Str::uuid7(), $url), $headers)->assertStatus(404);
        $other = $this->evaluator($t);
        self::assertContains($this->getJson($url, ['Authorization' => "Bearer {$other['token']}"] + $headers)->getStatusCode(), [404, 409]);

        $report = (new SbomReport($digest))->cve('CVE-2026-1000');
        $inventory = $this->send($lease, 'inventory.ndjson', $report->inventory());
        $this->agentPost($agent['token'], "jobs/{$lease['job_id']}/attempts/{$lease['attempt_id']}/complete", ['generation' => $lease['generation'], 'lease_token' => $lease['lease_token'], 'result' => $report->result($lease['parameters']['sbom_sha256'], $inventory), 'artifact_ids' => [$inventory]]);
        $this->ingest($t);

        $seen = $this->actingAs($t->owner)->getJson($t->url("applications/{$t->applicationId}/imports"))->assertOk()->json('data.0');
        self::assertSame([$import['id'], 'accepted', 'syft 1.58.0', true, 'complete'], [$seen['id'], $seen['status'], $seen['generator'], $seen['subject_verified'], $seen['evaluation']['state']]);
        $this->getJson($t->url("applications/{$t->applicationId}"))->assertJsonPath('data.build', 'imported')->assertJsonPath('data.runtime', 'not_observed');
    }

    public function test_replay_returns_the_same_import_and_altered_bytes_are_refused(): void
    {
        $t = $this->world->tenant('alpha');
        $token = $this->ciToken($t);
        $first = $this->importSbom($token, self::digest('v1'))->json('data.id');
        self::assertSame($first, $this->importSbom($token, self::digest('v1'), expected: 200)->json('data.id'));
        $this->importSbom($token, self::digest('v2'), expected: 422, headers: ['X-Content-SHA256' => str_repeat('0', 64)])->assertJsonPath('code', 'DIGEST_MISMATCH');
        $this->importSbom($token, self::digest('v2'), expected: 413, headers: ['X-Content-Size' => '5']);
        $this->importSbom($token, 'sha256:zz', expected: 422);
        $this->importSbom($token, self::digest('v2'), expected: 413, headers: ['X-Content-Size' => '99999999999']);
        self::assertSame(1, World::root()->selectOne("SELECT count(*) AS n FROM jobs WHERE type = 'sbom.rescan'")->n);
        self::assertSame(strlen(Report::SBOM), (int) World::root()->selectOne('SELECT used_bytes FROM organization_storage WHERE organization_id = ?', [$t->id])->used_bytes, 'un envoi refusé ne consomme pas le quota');
    }

    public function test_contradictory_subject_is_rejected_and_an_unstated_one_is_a_visible_limit(): void
    {
        $t = $this->world->tenant('alpha');
        $token = $this->ciToken($t);
        $agent = $this->evaluator($t);
        $this->importSbom($token, self::digest('v1'));
        self::assertSame('rejected', $this->evaluate($t, $agent, (new SbomReport(self::digest('autre')))->cve('CVE-2026-1000'))->status);
        $list = fn () => $this->actingAs($t->owner)->getJson($t->url("applications/{$t->applicationId}/imports"))->json('data.0');
        self::assertSame(['rejected', 'SUBJECT_MISMATCH'], [$list()['status'], $list()['error_code']]);
        self::assertSame(0, World::root()->selectOne('SELECT count(*) AS n FROM snapshot_vulnerabilities')->n);

        $this->importSbom($token, self::digest('v2'));
        self::assertSame('partial', $this->evaluate($t, $agent, new SbomReport(null))->completeness);
        self::assertSame(['accepted', false, ['subject_unverified']], [$list()['status'], $list()['subject_verified'], $list()['evaluation']['limits']]);
    }

    public function test_token_is_limited_to_its_application_ability_and_lifetime(): void
    {
        $t = $this->world->tenant('alpha');
        $b = $this->world->tenant('beta');
        $this->environment($t);
        $sbomOnly = $this->ciToken($t, ['sbom.write']);
        $this->attest($sbomOnly, 'prod', [['component' => 'api', 'commit' => str_repeat('a', 40)]], 403);
        $deployOnly = $this->ciToken($t, ['deployment.write']);
        $this->importSbom($deployOnly, self::digest('v1'), expected: 403);
        // Un jeton de CI n'ouvre aucune autre porte ; un jeton d'agent n'ouvre pas celle-ci.
        $this->app['auth']->forgetGuards();
        $this->getJson($t->url('applications'), ['Authorization' => "Bearer {$sbomOnly}"])->assertStatus(401);
        $this->agentPost($sbomOnly, 'heartbeat', ['version' => 'x', 'capabilities' => [], 'capacity' => 1, 'active_attempts' => []], 401);
        $this->importSbom($this->world->agent($t)['token'], self::digest('v1'), expected: 401);

        $import = $this->importSbom($sbomOnly, self::digest('v1'))->json('data.id');
        $this->getJson("/api/v1/ci/sboms/{$import}", ['Authorization' => 'Bearer '.$this->ciToken($b)])->assertStatus(404);
        $second = $this->actingAs($t->owner)->postJson($t->url('applications'), ['slug' => 'autre', 'name' => 'Autre', 'criticality' => 'low'])->json('data.id');
        $this->getJson("/api/v1/ci/sboms/{$import}", ['Authorization' => 'Bearer '.$this->ciToken($t, applicationId: $second)])->assertStatus(404);

        World::root()->update("UPDATE machine_tokens SET created_at = created_at - interval '100 days', expires_at = clock_timestamp() - interval '1 second' WHERE abilities = '[\"sbom.write\"]'");
        $this->importSbom($sbomOnly, self::digest('v1'), expected: 401);
        $id = World::root()->selectOne("SELECT id FROM machine_tokens WHERE abilities = '[\"deployment.write\"]'")->id;
        $this->actingAs($t->owner)->postJson($t->url("machine-tokens/{$id}/revoke"), ['reason' => 'fuite supposée'])->assertStatus(204);
        $this->attest($deployOnly, 'prod', [['component' => 'api', 'commit' => str_repeat('a', 40)]], 401);
    }

    public function test_the_token_is_shown_once_and_never_stored(): void
    {
        $t = $this->world->tenant('alpha');
        $key = (string) Str::uuid7();
        $body = ['name' => 'ci', 'application_id' => $t->applicationId, 'pool_id' => $t->poolId, 'abilities' => ['sbom.write']];
        $token = $this->actingAs($t->owner)->postJson($t->url('machine-tokens'), $body, ['Idempotency-Key' => $key])->assertCreated()->json('data.token');
        self::assertMatchesRegularExpression('/^gci_/', $token);
        $this->postJson($t->url('machine-tokens'), $body, ['Idempotency-Key' => $key])->assertCreated()->assertJsonPath('data.token', null);
        $this->getJson($t->url('machine-tokens'))->assertJsonPath('data.0.token', null)->assertJsonPath('data.0.status', 'active');
        foreach (['machine_tokens', 'audit_logs', 'idempotency_records'] as $table) {
            self::assertStringNotContainsString($token, json_encode(World::root()->select("SELECT * FROM {$table}")));
        }
        $b = $this->world->tenant('beta');
        $this->postJson($t->url('machine-tokens'), ['pool_id' => $b->poolId] + $body)->assertStatus(422);
        $this->postJson($t->url('machine-tokens'), ['application_id' => $b->applicationId] + $body)->assertStatus(422);
    }

    public function test_evidence_level_cannot_be_chosen_by_the_caller(): void
    {
        $t = $this->world->tenant('alpha');
        $environment = $this->environment($t);
        $token = $this->ciToken($t);
        $resources = [['component' => 'api', 'commit' => str_repeat('a', 40)]];
        $this->attest($token, 'prod', $resources, 422, ['evidence' => 'observed']);
        $this->declareDeployment($t, $environment, $resources, 422, ['evidence' => 'ci_attested']);
        $this->attest($token, 'prod', $resources)->assertJsonPath('data.evidence', 'ci_attested');
        $this->declareDeployment($t, $environment, $resources)->assertJsonPath('data.evidence', 'declared');
        $this->attest($token, 'inconnu', $resources, 422);
        $this->declareDeployment($t, $environment, $resources, 422, ['deployed_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 3600)]);
        $this->expectExceptionMessage('violates check constraint');
        World::root()->update("UPDATE deployments SET evidence = 'observed'");
    }

    public function test_attestation_replay_is_idempotent_and_a_reused_key_conflicts(): void
    {
        $t = $this->world->tenant('alpha');
        $this->environment($t);
        $token = $this->ciToken($t);
        $key = (string) Str::uuid7();
        $a = [['component' => 'api', 'commit' => str_repeat('a', 40)]];
        $id = $this->attest($token, 'prod', $a, key: $key)->json('data.id');
        self::assertSame($id, $this->attest($token, 'prod', $a, key: $key)->json('data.id'));
        $this->attest($token, 'prod', [['component' => 'api', 'commit' => str_repeat('b', 40)]], 409, key: $key);
        $this->postJson('/api/v1/ci/deployments', ['environment' => 'prod', 'resources' => $a], ['Authorization' => "Bearer {$token}"])->assertStatus(422);
        self::assertSame(1, World::root()->selectOne('SELECT count(*) AS n FROM deployments')->n);
    }

    public function test_restored_installation_refuses_ci(): void
    {
        $t = $this->world->tenant('alpha');
        $token = $this->ciToken($t);
        World::root()->update("UPDATE installation_state SET mode = 'restored'");
        $this->importSbom($token, self::digest('v1'), expected: 503);
    }

    public function test_retention_keeps_the_sbom_of_versions_in_service(): void
    {
        $t = $this->world->tenant('alpha');
        $token = $this->ciToken($t);
        $this->environment($t);
        foreach (['v1', 'v2', 'v3'] as $v) {
            $this->importSbom($token, self::digest($v));
        }
        $this->attest($token, 'prod', [['component' => 'api', 'image' => 'registre.synthetic.test/api', 'digest' => self::digest('v1')]]);
        World::root()->update("UPDATE artifacts SET expires_at = clock_timestamp() - interval '1 day'");
        app()->forgetScopedInstances();
        app(ArtifactIntake::class)->purge();
        $kept = array_column(World::root()->select("SELECT i.digest FROM artifacts a JOIN evidence_imports i ON i.id = a.import_id WHERE a.state = 'ready' ORDER BY i.received_at"), 'digest');
        self::assertSame([substr(self::digest('v1'), 7), substr(self::digest('v3'), 7)], $kept, 'en service, et dernière reçue');
    }
}
