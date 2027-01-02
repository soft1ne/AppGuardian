<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Entitlements\Entitlements;
use App\Domain\Entitlements\Feature;
use App\Domain\Entitlements\Limit;
use App\Domain\Identity\Role;
use App\Support\Problem;
use Illuminate\Database\QueryException;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\Report;
use Tests\Support\RunsRemediations;
use Tests\Support\World;
use Tests\TestCase;

/** Correction : préparer, vérifier, approuver, publier, observer. Cinq actes distincts (AC-M05 à M09, M19, N-5 à N-8, AC-17). */
final class RemediationTest extends TestCase
{
    use RunsRemediations;

    public function test_a_correction_goes_from_finding_to_production_without_ever_claiming_more_than_proven(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $m = $this->prepare($r, $action)->json('data');
        self::assertSame(['preparing', null, false, 'not_evaluated'], [$m['status'], $m['verdict'], $m['patch_available'], $m['regression_risk']]);
        self::assertSame([['1.0.0'], '1.0.1', 'CVE-2026-0001', Report::COMMIT, 'synthetic-db'], [$m['from'], $m['to'], $m['provenance']['vulnerabilities'][0]['advisory'], $m['provenance']['commit'], $m['provenance']['knowledge_bundle_id']]);

        $lease = $this->resolveWith($r, $agent);
        self::assertSame([['1.0.0'], '1.0.1', false, 'refs/heads/main'], [$lease['parameters']['from'], $lease['parameters']['to'], $lease['parameters']['allow_recent'], $lease['parameters']['locator']['ref']]);
        $m = $this->remediation($t, $m['id']);
        self::assertSame(['verifying', null, false], [$m['status'], $m['verdict'], $m['patch_available']]);
        $this->getJson($t->url("remediations/{$m['id']}/patch"))->assertStatus(409); // préparé n'est pas vérifié

        $verify = $this->take($r, $agent, 'remediation.verify');
        $set = $verify['parameters']['change_set_artifact_id'];
        $this->app->forgetScopedInstances();
        $headers = ['Authorization' => "Bearer {$agent['token']}", 'X-Lease-Generation' => (string) $verify['generation'], 'X-Lease-Token' => $verify['lease_token']];
        $this->get("/api/v1/agents/jobs/{$verify['job_id']}/attempts/{$verify['attempt_id']}/inputs/{$set}", $headers)->assertOk();
        $other = World::root()->selectOne("SELECT id FROM artifacts WHERE kind = 'patch'")->id;
        $this->app->forgetScopedInstances();
        $this->get("/api/v1/agents/jobs/{$verify['job_id']}/attempts/{$verify['attempt_id']}/inputs/{$other}", $headers)->assertStatus(404);
        $this->done($verify, self::facts());
        $m = $this->remediation($t, $m['id']);
        self::assertSame(['verified', 'verified', true, []], [$m['status'], $m['verdict'], $m['patch_available'], $m['risks']]);
        self::assertSame('not_performed', array_column($m['checks'], 'state', 'code')['functional']);
        self::assertSame(['publication_disabled', 'opening_effect_unknown'], $m['publication']['obstacles']);
        self::assertSame(['approve', 'reject', 'revise', 'cancel', 'download'], $m['allowed_actions']);
        $this->get($t->url("remediations/{$m['id']}/patch"))->assertOk()->assertHeader('Content-Type', 'text/x-diff; charset=UTF-8')->assertSee('SYNTHETIC 1.0.1', false);

        $this->publishRemediation($t, $m, 409)->assertJsonPath('code', 'INVALID_STATE'); // approuver d'abord
        $this->decide($t, $m, $t->owner);
        $this->publishRemediation($t, $m, 409)->assertJsonPath('code', 'PUBLICATION_NOT_POSSIBLE');
        $publisher = $this->publisher($r);
        $this->publishRemediation($t, $m);
        $publish = $this->take($r, $publisher, 'change.publish');
        self::assertEquals([$m['context_digest'], ['fixed' => 1, 'remaining' => 0, 'changed' => 1]], [$publish['parameters']['context_digest'], $publish['parameters']['summary']]);
        $this->done($publish, self::receipt());
        $m = $this->remediation($t, $m['id']);
        self::assertSame(['publishing', true, null], [$m['status'], $m['publication']['uncertain'], $m['review_url']], 'le reçu du publicateur ne suffit pas');

        $this->observeNow($r, $agent, self::seen());
        $m = $this->remediation($t, $m['id']);
        self::assertSame(['published', false, 'open', 'not_merged', 'https://gitlab.synthetic.test/synthetic/projet-42/-/merge_requests/7'], [$m['status'], $m['publication']['uncertain'], $m['publication']['state'], $m['deployment'], $m['review_url']]);
        $this->observeNow($r, $agent, self::seen('merged'));
        $this->followup();
        self::assertSame(['merged', 'unknown'], array_values(array_intersect_key($this->remediation($t, $m['id']), ['status' => 0, 'deployment' => 0])), 'fusionné ne veut pas dire déployé');

        // Mise en production du même commit que le code corrigé, attestée et analysée.
        $this->environment($t);
        $ci = $this->ciToken($t);
        $this->attest($ci, 'prod', [['component' => 'api', 'commit' => Report::COMMIT]]);
        $this->followup();
        self::assertSame('waiting', $this->remediation($t, $m['id'])['deployment'], 'la production porte encore l\'ancienne version');
        // La fusion a demandé elle-même l'analyse du code fusionné.
        $this->finish($r, $this->claimScan($r), Report::make()->at('e')->library('lodash', '1.0.1'));
        $this->ingest($t);
        $this->attest($ci, 'prod', [['component' => 'api', 'commit' => str_pad('e', 40, '0')]]);
        $this->followup();
        self::assertSame(['deployed', 'observed'], array_values(array_intersect_key($this->remediation($t, $m['id']), ['status' => 0, 'deployment' => 0])));
        self::assertSame(['not_evaluated'], array_unique(array_column([$this->remediation($t, $m['id'])], 'regression_risk')));
        $audit = array_column(World::root()->select("SELECT action FROM audit_logs WHERE resource_type = 'remediation' ORDER BY occurred_at, id"), 'action');
        foreach (['prepared', 'verifying', 'judged', 'verified', 'approved', 'publish_requested', 'publish_finished', 'published', 'merged', 'deployed'] as $step) {
            self::assertContains("remediations.{$step}", $audit);
        }
    }

    public static function refusals(): array
    {
        $v = fn (string $id, string $name, string $severity = 'high') => ['id' => $id, 'severity' => $severity, 'package' => $name, 'version' => '1.0.0'];
        $knowledge = fn (array $o) => ['analysis' => ['state' => 'complete', 'scanner_version' => '1', 'knowledge' => $o + ['bundle_id' => 'b', 'updated_at' => gmdate('Y-m-d\TH:i:s\Z'), 'stale' => false]]];

        return [
            'contenu hors périmètre' => [['violations' => ['manifest_field_changed']], 'blocked', 'refused', 'scope_failed'],
            'contenu différent de celui préparé' => [['content_digest' => hash('sha256', 'autre')], 'blocked', 'refused', 'coherence_failed'],
            'changements différents' => [['changes' => self::changes(['added' => [['name' => 'x', 'version' => '1']]])], 'blocked', 'refused', 'coherence_failed'],
            'cible non atteinte' => [['target_reached' => false], 'blocked', 'refused', 'target_failed'],
            'branche avancée' => [['base_is_current' => false], 'stale', 'refused', 'base_changed'],
            'vulnérabilité non corrigée' => [['vulnerabilities' => ['before' => 1, 'after' => 1, 'fixed' => [], 'remaining' => [$v('CVE-2026-0001', 'lodash')], 'introduced' => []]], 'blocked', 'refused', 'resolved_failed'],
            'vulnérabilité apportée' => [['vulnerabilities' => ['before' => 1, 'after' => 1, 'fixed' => [$v('CVE-2026-0001', 'lodash')], 'remaining' => [], 'introduced' => [$v('CVE-2026-9', 'ajout', 'low')]]], 'blocked', 'refused', 'introduced_failed'],
            'base périmée' => [$knowledge(['stale' => true]), 'blocked', 'unknown', 'analysis_unknown'],
            'base ancienne dite fraîche' => [$knowledge(['updated_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 8 * 86400)]), 'blocked', 'unknown', 'analysis_unknown'],
            'base du futur' => [$knowledge(['updated_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 3 * 86400)]), 'blocked', 'unknown', 'analysis_unknown'],
            'analyse partielle' => [['analysis' => ['state' => 'partial'] + self::facts()['analysis']], 'blocked', 'unknown', 'analysis_unknown'],
            'analyse en panne' => [['analysis' => ['state' => 'error', 'scanner_version' => null, 'knowledge' => null], 'vulnerabilities' => null], 'blocked', 'unknown', 'analysis_unknown'],
        ];
    }

    #[DataProvider('refusals')]
    public function test_what_is_not_proven_is_never_verified(array $facts, string $status, string $verdict, string $reason): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $m = $this->verifiedRemediation($r, $action, $agent, $facts);
        self::assertSame([$status, $verdict, $reason, false], [$m['status'], $m['verdict'], $m['reason'], $m['patch_available']]);
        $this->decide($t, $m, $t->owner, expected: 409);
        $this->get($t->url("remediations/{$m['id']}/patch"))->assertStatus(409);
    }

    public function test_a_target_that_brings_a_known_fault_is_raised_to_the_version_that_fixes_it(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $brings = fn (string $to, array $fixes, string $package = 'lodash') => ['vulnerabilities' => ['introduced' => [['id' => 'CVE-2026-9', 'severity' => 'medium', 'package' => $package, 'version' => $to, 'fixed_versions' => $fixes]]] + self::facts()['vulnerabilities']];
        $m = $this->verifiedRemediation($r, $action, $agent, $brings('1.0.1', ['1.0.2']));
        self::assertSame(['blocked', 'introduced_failed', '1.0.1'], [$m['status'], $m['reason'], $m['to']]);
        $revise = function () use ($t, &$m): array {
            $this->actingAs($t->owner)->postJson($t->url("remediations/{$m['id']}/revisions"))->assertStatus(202);

            return $this->remediation($t, $m['id']);
        };
        self::assertSame(['1.0.2', false], [$revise()['to'], $this->remediation($t, $m['id'])['major']]);
        $this->resolveWith($r, $agent);
        // La version suivante en apporte une aussi, corrigée dans une autre version majeure. Puis plus aucune correction connue.
        $this->done($this->take($r, $agent, 'remediation.verify'), self::facts($brings('1.0.2', ['2.0.0'])));
        self::assertSame(['2.0.0', true], [$revise()['to'], $this->remediation($t, $m['id'])['major']]);
        $this->resolveWith($r, $agent);
        $this->done($this->take($r, $agent, 'remediation.verify'), self::facts($brings('2.0.0', ['1.9.0', 'illisible'])));
        self::assertSame('2.0.0', $revise()['to']);
        // Une nouvelle correction du même paquet repart de ce qui a été appris ; une autre organisation n'en sait rien.
        $this->actingAs($t->owner)->postJson($t->url("remediations/{$m['id']}/cancel"), ['reason' => 'SYNTHETIC'])->assertOk();
        self::assertSame('2.0.0', $this->remediation($t, $this->prepare($r, $action)->json('data.id'))['to']);
        $other = $this->world->tenant('beta');
        [$r2, $action2] = $this->vulnerable($other);
        self::assertSame('1.0.1', $this->remediation($other, $this->prepare($r2, $action2)->json('data.id'))['to']);
    }

    public function test_an_approval_covers_one_exact_content(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $m = $this->verifiedRemediation($r, $action, $agent);
        $this->publisher($r);
        $this->decide($t, ['context_digest' => str_repeat('0', 64)] + $m, $t->owner, expected: 409)->assertJsonPath('code', 'CORRECTION_CHANGED');
        $this->decide($t, ['revision' => 2] + $m, $t->owner, expected: 409);
        $admin = $this->world->member($t, Role::Admin);
        $this->decide($t, $m, $admin);
        $this->publishRemediation($t, ['context_digest' => str_repeat('0', 64)] + $m, 409);

        // La personne perd son rôle, puis l'approbation expire : dans les deux cas elle ne vaut plus.
        World::root()->update("UPDATE memberships SET role = 'maintainer' WHERE user_id = ?", [$admin->id]);
        self::assertFalse($this->remediation($t, $m['id'])['approval']['valid']);
        $this->publishRemediation($t, $m, 409)->assertJsonPath('code', 'APPROVAL_INVALID');
        World::root()->update("UPDATE memberships SET role = 'admin' WHERE user_id = ?", [$admin->id]);
        World::root()->update("UPDATE remediation_approvals SET created_at = created_at - interval '80 hours', expires_at = expires_at - interval '80 hours'");
        $this->publishRemediation($t, $m, 409)->assertJsonPath('code', 'APPROVAL_INVALID');
        $this->decide($t, $m, $admin); // à redonner

        // Une règle change : le verdict a été rendu avec une autre.
        $rules = ['allow_major' => true, 'max_introduced_severity' => 'none', 'allow_install_scripts' => false, 'second_person' => 'always', 'approval_hours' => 72];
        $this->app->forgetScopedInstances();
        $this->actingAs($t->owner)->putJson($t->url('remediation-policy'), ['rules' => $rules], ['If-Match' => '"0"'])->assertOk()->assertJsonPath('data.version', 1);
        $this->putJson($t->url('remediation-policy'), ['rules' => $rules], ['If-Match' => '"0"'])->assertStatus(412);
        $this->putJson($t->url('remediation-policy'), ['rules' => $rules])->assertStatus(428);
        $this->publishRemediation($t, $m, 409)->assertJsonPath('code', 'POLICY_CHANGED');

        // Nouvelle révision : l'ancienne approbation ne la couvre pas, et l'ancienne révision reste lisible.
        $this->app->forgetScopedInstances();
        $this->actingAs($t->owner)->postJson($t->url("remediations/{$m['id']}/revisions"))->assertStatus(202)->assertJsonPath('data.approval', null);
        $this->resolveWith($r, $agent);
        $this->done($this->take($r, $agent, 'remediation.verify'), self::facts());
        $next = $this->remediation($t, $m['id']);
        self::assertSame([2, 'verified', 1, [2, 1]], [$next['revision'], $next['status'], $next['policy_version'], array_column($next['history'], 'revision')]);
        self::assertNotSame($m['context_digest'], $next['context_digest']);
        $this->decide($t, $m, $admin, expected: 409);
        $this->decide($t, $next, $t->owner, expected: 409)->assertJsonPath('code', 'SECOND_PERSON_REQUIRED');
        $this->decide($t, $next, $admin);
        $this->decide($t, $next, $admin, expected: 409)->assertJsonPath('code', 'INVALID_STATE');
    }

    public function test_the_database_itself_freezes_judged_revisions_and_refuses_self_granted_exceptions(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $m = $this->verifiedRemediation($r, $action, $agent);
        $this->decide($t, $m, $t->owner);
        $app = fn (string $sql) => $this->world->in($t->id, fn () => \DB::statement($sql));
        foreach (["UPDATE remediation_revisions SET content_digest = repeat('a', 64)", "UPDATE remediation_approvals SET decision = 'rejected'", 'DELETE FROM remediation_approvals', 'DELETE FROM external_actions',
            "INSERT INTO policy_exceptions (id, organization_id, rule, ecosystem, package, version, reason, status, requested_by, decided_by, decided_at, expires_at) SELECT gen_random_uuid(), '{$t->id}', 'install_script', 'npm', 'x', '1', 'motif de test', 'approved', id, id, now(), now() + interval '1 day' FROM users LIMIT 1",
            "UPDATE remediations SET status = 'deployed'"] as $sql) {
            try {
                $app($sql);
                self::fail("accepté : {$sql}");
            } catch (QueryException $e) {
                self::assertMatchesRegularExpression('/déjà jugée|permission denied|check constraint/', $e->getMessage());
            }
        }
    }

    public function test_exceptions_need_two_people_and_stop_counting_when_withdrawn(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $maintainer = $this->world->member($t, Role::Maintainer);
        $security = $this->world->member($t, Role::Security);
        $ask = fn ($as, string $rule, string $package, string $version) => $this->actingAs($as)->postJson($t->url('policy-exceptions'), ['rule' => $rule, 'ecosystem' => 'npm', 'package' => $package, 'version' => $version, 'reason' => 'SYNTHETIC motif', 'expires_in_days' => 7])->assertCreated()->json('data.id');
        $say = function ($as, string $id, string $decision, int $expected = 200) use ($t) {
            $this->app->forgetScopedInstances();

            return $this->actingAs($as)->postJson($t->url("policy-exceptions/{$id}/decide"), ['decision' => $decision])->assertStatus($expected);
        };
        // N-6 : version trop récente, refusée puis permise par une dérogation tracée.
        $id = $this->prepare($r, $action)->json('data.id');
        $this->done($this->take($r, $agent, 'remediation.resolve'), ['schema_version' => 1, 'outcome' => 'blocked', 'reason' => 'version_too_recent', 'subject' => 'lodash@1.0.1', 'direct' => null, 'base_commit' => Report::COMMIT, 'proposal' => null, 'warnings' => []]);
        self::assertSame(['blocked', 'version_too_recent', 'lodash@1.0.1'], array_values(array_intersect_key($this->remediation($t, $id), ['status' => 0, 'reason' => 0, 'reason_subject' => 0])));
        $recent = $ask($t->owner, 'recent_version', 'lodash', '1.0.1');
        $say($t->owner, $recent, 'approved', 409)->assertJsonPath('code', 'SECOND_PERSON_REQUIRED');
        $say($maintainer, $recent, 'approved', 403);
        $say($security, $recent, 'revoked', 409);
        $say($security, $recent, 'approved')->assertJsonPath('data.status', 'approved')->assertJsonPath('data.decided_by', $security->email);

        // Un script d'installation nouveau demande sa propre exception, pour ce paquet et cette version.
        $script = $ask($maintainer, 'install_script', 'ajout', '2.0.0');
        $changes = ['added' => [['name' => 'ajout', 'version' => '2.0.0']], 'install_scripts' => [['name' => 'ajout', 'version' => '2.0.0']]];
        $revise = function () use ($t, $id, $r, $agent, $changes): array {
            $this->app->forgetScopedInstances();
            $this->actingAs($t->owner)->postJson($t->url("remediations/{$id}/revisions"))->assertStatus(202);
            self::assertTrue($this->resolveWith($r, $agent, $changes)['parameters']['allow_recent']);
            $this->done($this->take($r, $agent, 'remediation.verify'), self::facts(['changes' => self::changes($changes)]));

            return $this->remediation($t, $id);
        };
        self::assertSame(['blocked', 'install_scripts_failed'], array_values(array_intersect_key($revise(), ['status' => 0, 'reason' => 0])));
        $say($security, $script, 'approved');
        $m = $revise();
        $states = array_column($m['checks'], 'state', 'code');
        self::assertSame(['verified', 'waived', 'waived', ['install_script', 'exception_used']], [$m['status'], $states['install_scripts'], $states['release_age'], $m['risks']]);
        self::assertNotContains('approve', $m['allowed_actions']);
        $this->decide($t, $m, $t->owner, expected: 409)->assertJsonPath('code', 'SECOND_PERSON_REQUIRED');
        $this->decide($t, $m, $security);
        $this->publisher($r);
        $say($t->owner, $recent, 'revoked')->assertJsonPath('data.status', 'revoked');
        $this->publishRemediation($t, $m, 409)->assertJsonPath('code', 'POLICY_CHANGED');
    }

    public function test_the_emergency_stop_reaches_a_running_publication_and_nothing_is_assumed_afterwards(): void
    {
        foreach (['organization', 'installation'] as $i => $scope) {
            $t = $this->world->tenant("org{$i}");
            [$r, $action, $agent] = $this->vulnerable($t);
            $publisher = $this->publisher($r);
            $m = $this->verifiedRemediation($r, $action, $agent);
            $this->decide($t, $m, $t->owner);
            $this->publishRemediation($t, $m);
            $lease = $this->take($r, $publisher, 'change.publish');
            $this->app->forgetScopedInstances();
            if ($scope === 'organization') {
                $this->actingAs($this->world->member($t, Role::Viewer))->postJson($t->url('remediation-control/stop'), ['reason' => 'SYNTHETIC incident'])->assertStatus(403);
                $this->actingAs($this->world->member($t, Role::Maintainer))->postJson($t->url('remediation-control/stop'), ['reason' => 'SYNTHETIC incident'])->assertOk()->assertJsonPath('data.stopped', true);
            } else {
                $this->artisan('guardian:remediations stop')->assertExitCode(1);
                $this->artisan('guardian:remediations stop --reason="SYNTHETIC incident"')->assertExitCode(0);
            }
            // Dernière question du publicateur avant d'écrire.
            $this->attempt($lease['as'], $lease, 'heartbeat', ['phase' => 'publish'])->assertJsonPath('cancel_requested', true);
            $this->failed($lease, 'CANCELLED');
            $seen = $this->remediation($t, $m['id']);
            self::assertSame(['publishing', true], [$seen['status'], $seen['publication']['uncertain']]);
            $this->observeNow($r, $agent, self::seen(null, null));
            $seen = $this->remediation($t, $m['id']);
            self::assertSame(['approved', 'cancelled', false, ['stopped']], [$seen['status'], $seen['reason'], $seen['publication']['uncertain'], $seen['publication']['obstacles']]);
            $this->publishRemediation($t, $m, 409)->assertJsonPath('code', 'REMEDIATION_STOPPED');
            $this->actingAs($t->owner)->postJson($t->url("remediations/{$m['id']}/revisions"))->assertStatus(409);
            self::assertSame('ingested', $this->scan($r, Report::make()->library('lodash')->cve('CVE-2026-0001'))->status, 'l\'analyse continue');
            $this->app->forgetScopedInstances();
            $scope === 'organization' ? $this->actingAs($t->owner)->postJson($t->url('remediation-control/resume'), ['reason' => 'SYNTHETIC fin'])->assertOk() : $this->artisan('guardian:remediations resume')->assertExitCode(0);
            $this->publishRemediation($t, $m);
        }
    }

    public function test_the_stop_cancels_waiting_work(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action] = $this->vulnerable($t);
        $id = $this->prepare($r, $action)->json('data.id');
        $this->actingAs($t->owner)->postJson($t->url('remediation-control/stop'), ['reason' => 'SYNTHETIC'])->assertOk();
        $this->ingest($t);
        self::assertSame(['cancelled', 'stopped'], array_values(array_intersect_key($this->remediation($t, $id), ['status' => 0, 'reason' => 0])));
        self::assertSame('cancelled', World::root()->selectOne("SELECT status FROM jobs WHERE type = 'remediation.resolve'")->status);
        $this->prepare($r, $action, expected: 409)->assertJsonPath('code', 'REMEDIATION_STOPPED');
    }

    public function test_the_git_host_has_the_last_word_on_what_was_published(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $publisher = $this->publisher($r);
        $m = $this->verifiedRemediation($r, $action, $agent);
        $this->decide($t, $m, $t->owner);
        $status = fn () => array_values(array_intersect_key($this->remediation($t, $m['id']), ['status' => 0, 'reason' => 0]));
        $try = function (?string $code, array $seen) use ($t, $m, $r, $publisher, $agent, $status): array {
            $this->publishRemediation($t, $m);
            $lease = $this->take($r, $publisher, 'change.publish');
            $code === null ? $this->done($lease, self::receipt()) : $this->failed($lease, $code);
            $this->observeNow($r, $agent, $seen);

            return $status();
        };
        self::assertSame(['approved', 'branch_conflict'], $try('BRANCH_CONFLICT', self::seen('open', 'f')), 'la demande d\'un autre n\'est pas la nôtre');
        self::assertSame(['approved', 'local_policy_denied'], $try('LOCAL_POLICY_DENIED', self::seen(null, null)));
        // L'hôte n'a pas encore ouvert la demande : on relit. Passé un délai, on le dit.
        self::assertSame(['publishing', null], $try(null, self::seen(null)));
        World::root()->update("UPDATE external_actions SET updated_at = clock_timestamp() - interval '4 minutes' WHERE status = 'uncertain'");
        $this->observeNow($r, $agent, self::seen(null));
        self::assertSame(['approved', 'request_missing'], $status());
        self::assertSame(['approved', 'publication_unconfirmed'], $try('AUTH_INVALID', self::seen()));
        self::assertSame(['published', null], $try(null, self::seen()));
        $this->observeNow($r, $agent, self::seen('open', 'd'));
        self::assertSame(['published', 'branch_changed'], $status(), 'contenu modifié après coup : signalé');
        $this->prepare($r, $action, expected: 409)->assertJsonPath('code', 'REMEDIATION_ACTIVE');
        $this->observeNow($r, $agent, self::seen('closed', 'd'));
        self::assertSame('closed', $status()[0]);
        $this->app->forgetScopedInstances();
        $this->actingAs($t->owner)->postJson($t->url("remediations/{$m['id']}/revisions"))->assertStatus(202);
    }

    public function test_uncertainty_stays_visible_until_the_host_answers(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $publisher = $this->publisher($r);
        $m = $this->verifiedRemediation($r, $action, $agent);
        $this->decide($t, $m, $t->owner);
        $this->publishRemediation($t, $m);
        $lease = $this->take($r, $publisher, 'change.publish');
        $this->app->forgetScopedInstances();
        $this->actingAs($t->owner)->postJson($t->url("remediations/{$m['id']}/cancel"), ['reason' => 'SYNTHETIC'])->assertOk()->assertJsonPath('data.status', 'publishing')->assertJsonPath('data.reason', 'cancel_requested');
        $this->failed($lease, 'CANCELLED');
        $this->followup();
        $this->failed($this->take($r, $agent, 'change.observe'), 'NETWORK_TIMEOUT');
        $seen = $this->remediation($t, $m['id']);
        self::assertSame(['publishing', true], [$seen['status'], $seen['publication']['uncertain']], 'hôte injoignable : on ne conclut pas');
        $this->followup();
        self::assertSame(0, World::root()->selectOne("SELECT count(*) AS n FROM jobs WHERE type = 'change.observe' AND status = 'pending'")->n, 'relecture espacée, sans boucle');
        $this->observeNow($r, $agent, self::seen(null, null));
        self::assertSame('cancelled', $this->remediation($t, $m['id'])['status']);
    }

    public function test_a_result_that_cannot_be_recorded_ends_as_blocked_never_as_verified(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $id = $this->prepare($r, $action)->json('data.id');
        $this->resolveWith($r, $agent);
        World::root()->statement('ALTER TABLE remediation_revisions ADD CONSTRAINT synthetic_panne CHECK (verdict IS NULL)');
        try {
            $this->done($this->take($r, $agent, 'remediation.verify'), self::facts());
            self::assertSame('verifying', $this->remediation($t, $id)['status'], 'une panne passagère ne perd pas le résultat');
            World::root()->update('UPDATE outbox_events SET attempt_count = 50 WHERE published_at IS NULL');
            $this->ingest($t);
        } finally {
            World::root()->statement('ALTER TABLE remediation_revisions DROP CONSTRAINT synthetic_panne');
        }
        $m = $this->remediation($t, $id);
        self::assertSame(['blocked', 'ingestion_failed', null], [$m['status'], $m['reason'], $m['verdict']]);
        $this->ingest($t); // l'événement resté en file ne ressuscite rien
        self::assertSame('blocked', $this->remediation($t, $id)['status']);
    }

    public function test_a_moved_base_makes_the_correction_stale_and_restarts_an_analysis(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $this->publisher($r);
        $m = $this->verifiedRemediation($r, $action, $agent, ['base_is_current' => false]);
        self::assertSame(1, World::root()->selectOne("SELECT count(*) AS n FROM scans WHERE status = 'pending'")->n);
        $this->actingAs($t->owner)->postJson($t->url("remediations/{$m['id']}/revisions"))->assertStatus(409)->assertJsonPath('code', 'SCAN_PENDING');
        $lease = $this->agentPost($r->agent['token'], 'jobs/claim', ['capacity' => 1, 'job_types' => ['repository.scan'], 'capabilities' => [...self::TOOLS, "connection.{$r->connectionId}"], 'supported_schema_versions' => [1], 'wait_seconds' => 0])->json();
        $this->attempt($r, $lease, 'start');
        $this->finish($r, ['agent' => $r->agent] + $lease, Report::make()->at('b')->library('lodash')->cve('CVE-2026-0001'));
        $this->ingest($t);
        $this->app->forgetScopedInstances();
        $this->actingAs($t->owner)->postJson($t->url("remediations/{$m['id']}/revisions"))->assertStatus(202)->assertJsonPath('data.base_commit', str_pad('b', 40, '0'));
        $this->resolveWith($r, $agent, commit: str_pad('b', 40, '0'));
        $this->done($this->take($r, $agent, 'remediation.verify'), self::facts(['base_commit' => str_pad('b', 40, '0')]));
        $this->decide($t, $next = $this->remediation($t, $m['id']), $t->owner);
        // Une analyse ordinaire voit un nouveau commit : l'approbation tombe sans que personne ne clique.
        $this->scan($r, Report::make()->at('c')->library('lodash')->cve('CVE-2026-0001'));
        $this->followup();
        self::assertSame('stale', $this->remediation($t, $m['id'])['status']);
        $this->publishRemediation($t, $next, 409);
    }

    public function test_publication_conditions_are_explicit_and_closed_by_default(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $url = $t->url("resources/{$r->resourceId}/publication");
        $this->actingAs($t->owner)->getJson($url)->assertOk()->assertJsonPath('data.mode', 'download')->assertJsonPath('data.opening_effect', 'unknown');
        $put = fn (array $b) => $this->putJson($url, $b + ['mode' => 'draft', 'opening_effect' => 'none', 'accept_unprotected_target' => false]);
        $put([])->assertStatus(422);
        $put(['pool_id' => $t->poolId])->assertStatus(422); // le pool d'analyse ne publie pas
        foreach (['unknown', 'deploys'] as $effect) {
            $put(['opening_effect' => $effect, 'pool_id' => $t->poolId])->assertStatus(422);
        }
        $this->patchJson($t->url("pools/{$t->poolId}"), ['allowed_job_types' => ['repository.scan', 'change.publish']])->assertStatus(422);
        $this->publisher($r);
        $m = $this->verifiedRemediation($r, $action, $agent, ['repository' => ['target_protected' => false, 'branch_effects' => ['github_push_with_secrets']]]);
        self::assertSame(['target_unprotected'], $m['publication']['obstacles']);
        $pool = World::root()->selectOne("SELECT id FROM agent_pools WHERE name = 'publication'")->id;
        $this->app->forgetScopedInstances();
        $put(['pool_id' => $pool, 'accept_unprotected_target' => true])->assertOk()->assertJsonPath('data.unprotected_target_accepted_by', $t->owner->email);
        self::assertSame(['workflow_with_secrets'], $this->remediation($t, $m['id'])['publication']['obstacles']);
        World::root()->update("UPDATE agents SET last_seen_at = clock_timestamp() - interval '1 hour'");
        self::assertContains('publisher_offline', $this->remediation($t, $m['id'])['publication']['obstacles']);
    }

    public function test_only_eligible_actions_are_prepared_and_only_once(): void
    {
        $t = $this->world->tenant('alpha');
        $b = $this->world->tenant('beta');
        [$r, $action, $agent] = $this->vulnerable($t);
        [$foreign] = $this->vulnerable($b);
        $this->actingAs($t->owner)->postJson($t->url("maintenance-actions/{$action}/remediations"), ['resource_id' => $foreign->resourceId])->assertStatus(409)->assertJsonPath('code', 'NOT_CORRECTABLE');
        $this->prepare($r, $action, $this->world->member($t, Role::Viewer), 403);
        $id = $this->prepare($r, $action)->json('data.id');
        $this->prepare($r, $action, expected: 409)->assertJsonPath('code', 'REMEDIATION_ACTIVE');
        $detail = $this->actingAs($t->owner)->getJson($t->url("maintenance-actions/{$action}"))->assertOk();
        self::assertSame([$r->resourceId, $id], [$detail->json('data.repositories.0.resource_id'), $detail->json('data.repositories.0.remediation.id')]);
        $this->postJson($t->url("remediations/{$id}/cancel"), ['reason' => 'SYNTHETIC'])->assertOk()->assertJsonPath('data.status', 'cancelled');
        $this->ingest($t);
        $this->prepare($r, $action);
        // N-8 : absent du miroir, panne du registre : bloqué avec son motif, jamais contourné.
        $this->done($this->take($r, $agent, 'remediation.resolve'), ['schema_version' => 1, 'outcome' => 'blocked', 'reason' => 'version_absent', 'subject' => 'lodash@1.0.1', 'direct' => null, 'base_commit' => Report::COMMIT, 'proposal' => null, 'warnings' => []]);
        $last = $this->getJson($t->url("applications/{$t->applicationId}/remediations"))->assertOk()->assertJsonCount(2, 'data')->json('data.0');
        self::assertSame(['blocked', 'version_absent'], [$last['status'], $last['reason']]);
    }

    public function test_without_an_able_agent_the_request_is_refused_at_once(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        World::root()->update("UPDATE agents SET capabilities = capabilities - 'deps.npm.v1' WHERE id = ?", [$agent['agent_id']]);
        $this->prepare($r, $action, expected: 409)->assertJsonPath('code', 'RESOLVER_MISSING');
        World::root()->update("UPDATE agent_pools SET allowed_job_types = allowed_job_types - 'change.observe' WHERE id = ?", [$t->poolId]);
        $this->prepare($r, $action, expected: 409)->assertJsonPath('code', 'CORRECTIONS_NOT_ALLOWED');
        self::assertSame(0, World::root()->selectOne('SELECT count(*) AS n FROM remediations')->n);
    }

    public function test_major_changes_follow_the_policy(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t, override: ['fixed_versions' => ['2.0.0']]);
        $changes = ['changed' => [['name' => 'lodash', 'from' => '1.0.0', 'to' => '2.0.0']]];
        $m = $this->verifiedRemediation($r, $action, $agent, changes: $changes);
        self::assertSame([true, ['major_change']], [$m['major'], $m['risks']]);
        $this->decide($t, $m, $t->owner, expected: 409)->assertJsonPath('code', 'SECOND_PERSON_REQUIRED');
        $this->app->forgetScopedInstances();
        $this->actingAs($t->owner)->putJson($t->url('remediation-policy'), ['rules' => ['allow_major' => false, 'max_introduced_severity' => 'none', 'allow_install_scripts' => false, 'second_person' => 'never', 'approval_hours' => 1]], ['If-Match' => '"0"'])->assertOk();
        $this->postJson($t->url("remediations/{$m['id']}/revisions"))->assertStatus(409)->assertJsonPath('code', 'MAJOR_NOT_ALLOWED');
    }

    public function test_replayed_or_outdated_results_change_nothing(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action, $agent] = $this->vulnerable($t);
        $id = $this->prepare($r, $action)->json('data.id');
        $lease = $this->take($r, $agent, 'remediation.resolve');
        $this->actingAs($t->owner)->postJson($t->url("remediations/{$id}/cancel"), ['reason' => 'SYNTHETIC'])->assertOk();
        $this->failed($lease, 'CANCELLED');
        self::assertSame('cancelled_by_user', $this->remediation($t, $id)['reason']);
        $m = $this->verifiedRemediation($r, $action, $agent);
        World::root()->update('UPDATE outbox_events SET published_at = NULL');
        $this->ingest($t);
        self::assertSame($m, $this->remediation($t, $m['id']));
    }

    public function test_commercial_rights_are_asked_at_one_place_and_never_hide_findings(): void
    {
        $t = $this->world->tenant('alpha');
        [$r, $action] = $this->vulnerable($t);
        $this->app->instance(Entitlements::class, new class implements Entitlements
        {
            public function allows(Feature $feature): bool
            {
                return false;
            }

            public function limit(Limit $limit): int
            {
                return $limit === Limit::Applications ? 1 : ($limit === Limit::Agents ? 2 : 0);
            }
        });
        $this->prepare($r, $action, expected: 402)->assertJsonPath('code', 'ENTITLEMENT_REQUIRED');
        $this->prepare($r, $action, $this->world->member($t, Role::Viewer), 403); // la permission passe avant la licence
        $this->app->forgetScopedInstances();
        $this->actingAs($t->owner)->postJson($t->url('applications'), ['slug' => 'deux', 'name' => 'Deux', 'criticality' => 'low'])->assertStatus(402);
        try {
            $this->world->agent($t);
            self::fail('agent au-delà de la limite');
        } catch (Problem $e) {
            self::assertSame(402, $e->status);
        }
        $this->world->job($t);
        $this->agentPost($r->agent['token'], 'jobs/claim', ['capacity' => 1, 'job_types' => ['diagnostic.ping'], 'capabilities' => ['diagnostic.ping.v1'], 'supported_schema_versions' => [1], 'wait_seconds' => 0], 204);
        $this->app->forgetScopedInstances();
        $this->actingAs($t->owner)->getJson($t->url('findings'))->assertOk()->assertJsonCount(1, 'data');
        $this->getJson($t->url("applications/{$t->applicationId}/maintenance"))->assertOk();
    }
}
