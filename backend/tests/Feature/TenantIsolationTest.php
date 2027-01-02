<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Identity\Permission;
use App\Domain\Identity\Role;
use App\Infrastructure\Contracts\Contracts;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Tests\Support\Report;
use Tests\Support\Repository;
use Tests\Support\RunsRemediations;
use Tests\Support\Tenant;
use Tests\Support\World;
use Tests\TestCase;

/** AC-01 et AC-17 : parcours systématique de toutes les routes d'organisation. */
final class TenantIsolationTest extends TestCase
{
    use RunsRemediations;

    private ?Repository $repository = null;

    /** Corps valides par route, pour atteindre le contrôle testé et non une erreur de validation. */
    private function bodies(Tenant $t): array
    {
        $reason = ['reason' => 'motif de test'];

        return [
            'applications.create' => ['slug' => 'nouvelle', 'name' => 'Nouvelle', 'criticality' => 'low'],
            'applications.update' => ['name' => 'Renommée'],
            'applications.archive' => $reason, 'agents.revoke' => $reason, 'enrollment_tokens.revoke' => $reason, 'jobs.cancel' => $reason,
            'environments.create' => ['slug' => 'prod', 'kind' => 'prod', 'zone_id' => $t->zoneId],
            'zones.create' => ['name' => 'PROD', 'network_mode' => 'airgap'],
            'pools.create' => ['zone_id' => $t->zoneId, 'name' => 'p2', 'allowed_job_types' => []],
            'enrollment_tokens.create' => ['expires_in' => 60],
            'connections.create' => ['name' => 'nouvelle', 'pool_id' => $t->poolId, 'type' => 'gitlab', 'base_url' => 'https://gitlab.synthetic.test'],
            'connections.verify' => [],
            'resources.link' => ['connection_id' => (string) Str::uuid7(), 'project_key' => '42'],
            'pools.update' => ['allowed_job_types' => []],
            'machine_tokens.create' => ['name' => 'ci', 'application_id' => $t->applicationId, 'pool_id' => $t->poolId, 'abilities' => ['sbom.write']],
            'machine_tokens.revoke' => $reason,
            'deployments.declare' => ['environment_id' => (string) Str::uuid7(), 'resources' => [['component' => 'api', 'commit' => str_repeat('a', 40)]]],
            'notification_preference.update' => ['email_enabled' => true, 'minimum_severity' => 'low'],
            'remediations.create' => ['resource_id' => (string) Str::uuid7()],
            'remediations.decide' => ['expected_revision' => 1, 'context_digest' => str_repeat('a', 64), 'decision' => 'approved'],
            'remediations.publish' => ['expected_revision' => 1, 'context_digest' => str_repeat('a', 64)],
            'remediations.cancel' => $reason, 'remediation_control.stop' => $reason, 'remediation_control.resume' => $reason,
            'remediation_policy.update' => ['rules' => ['allow_major' => true, 'max_introduced_severity' => 'none', 'allow_install_scripts' => false, 'second_person' => 'never', 'approval_hours' => 72]],
            'publication.update' => ['mode' => 'download', 'opening_effect' => 'unknown', 'accept_unprotected_target' => false],
            'policy_exceptions.create' => ['rule' => 'recent_version', 'ecosystem' => 'npm', 'package' => 'lodash', 'version' => '1.0.1', 'reason' => 'motif de test', 'expires_in_days' => 1],
            'policy_exceptions.decide' => ['decision' => 'approved'],
            'scans.create' => ['resource_id' => (string) Str::uuid7()],
        ];
    }

    /** @return array<string, array{string, string}> nom => [méthode, chemin] */
    private function routes(string $org, array $ids): array
    {
        $out = [];
        foreach (Route::getRoutes() as $route) {
            if (str_contains($route->uri(), '{org}')) {
                $out[$route->getName()] = [$route->methods()[0], '/'.strtr($route->uri(), ['{org}' => $org] + $ids)];
            }
        }

        return $out;
    }

    private function ids(Tenant $t): array
    {
        $agent = $this->world->agent($t);

        $token = World::root()->selectOne('SELECT id FROM enrollment_tokens WHERE organization_id = ?', [$t->id])->id;

        [$r, $action, $fixer] = $this->vulnerable($t, $t->id === ($this->repository->tenant->id ?? $t->id) ? '42' : '43');
        $this->repository ??= $r;
        // Une correction approuvée, une publication demandée, une politique et une exception : chaque table de M2 a des lignes à protéger.
        $remediation = $this->verifiedRemediation($r, $action, $fixer);
        $this->publisher($r);
        $this->decide($t, $remediation, $t->owner);
        $this->publishRemediation($t, $remediation);
        $this->putJson($t->url('remediation-policy'), $this->bodies($t)['remediation_policy.update'], ['If-Match' => '"0"'])->assertOk();
        $this->postJson($t->url('remediation-control/resume'), ['reason' => 'SYNTHETIC'])->assertOk();
        $exception = $this->postJson($t->url('policy-exceptions'), $this->bodies($t)['policy_exceptions.create'])->assertCreated()->json('data.id');
        // Un déploiement attesté donne des expositions, un plan et des alertes : chaque nouvelle table a des lignes à protéger.
        $this->environment($t);
        $ci = $this->ciToken($t);
        $this->importSbom($ci, self::digest('v1'));
        $this->attest($ci, 'prod', [['component' => 'api', 'commit' => Report::make()->commit]]);
        $this->actingAs($t->owner)->putJson($t->url('notification-preference'), ['email_enabled' => false, 'minimum_severity' => 'high'])->assertOk();
        $this->refresh($t);
        $one = fn (string $table): string => World::root()->selectOne("SELECT id FROM {$table} WHERE organization_id = ? ORDER BY id LIMIT 1", [$t->id])->id;
        $inventory = ['{connection}' => $r->connectionId, '{scan}' => $one('scans'), '{remediation}' => $remediation['id'], '{exception}' => $exception, '{resource}' => $r->resourceId, '{finding}' => $one('findings'), '{artifact}' => $one('artifacts'),
            '{action}' => $action, '{machine_token}' => $one('machine_tokens'), '{notification}' => World::root()->selectOne('SELECT id FROM notification_events WHERE organization_id = ? AND announced', [$t->id])->id];
        $this->app['auth']->forgetGuards();

        return $inventory + ['{enrollment_token}' => $token, '{application}' => $t->applicationId, '{pool}' => $t->poolId, '{agent}' => $agent['agent_id'], '{job}' => $this->world->job($t)];
    }

    private function snapshot(Tenant $t): string
    {
        $state = [];
        foreach (['organizations' => 'id', 'memberships' => 'organization_id', 'zones' => 'organization_id', 'agent_pools' => 'organization_id', 'applications' => 'organization_id', 'environments' => 'organization_id', 'agents' => 'organization_id', 'jobs' => 'organization_id', 'enrollment_tokens' => 'organization_id', 'audit_logs' => 'organization_id', 'connections' => 'organization_id', 'resources' => 'organization_id', 'application_resources' => 'organization_id',
            'scans' => 'organization_id', 'snapshots' => 'organization_id', 'components' => 'organization_id', 'findings' => 'organization_id', 'finding_observations' => 'organization_id', 'vulnerabilities' => 'organization_id',
            'sboms' => 'organization_id', 'scan_runs' => 'organization_id', 'artifacts' => 'organization_id', 'organization_storage' => 'organization_id',
            ...array_fill_keys(['machine_tokens', 'evidence_imports', 'evaluations', 'snapshot_vulnerabilities', 'deployments', 'deployment_resources', 'exposures', 'support_statuses', 'maintenance_actions', 'application_watch', 'notification_events', 'notification_channels', 'notification_deliveries',
                'remediations', 'remediation_revisions', 'remediation_approvals', 'external_actions', 'remediation_policies', 'remediation_control', 'policy_exceptions', 'publication_settings'], 'organization_id')] as $table => $column) {
            $state[$table] = World::root()->select("SELECT to_jsonb(t) AS j FROM {$table} t WHERE {$column} = ? ORDER BY 1", [$t->id]);
        }

        return hash('sha256', serialize($state));
    }

    public function test_no_route_reveals_or_changes_another_tenant(): void
    {
        $a = $this->world->tenant('alpha');
        $b = $this->world->tenant('beta');
        $idsB = $this->ids($b);
        $before = $this->snapshot($b);
        $random = array_map(fn () => (string) Str::uuid7(), $idsB);
        $this->actingAs($a->owner);
        $count = 0;
        // 1. Organisation B directement. 2. Objets de B sous l'organisation A. 3. Objets inexistants : réponse identique.
        foreach ([[$b->id, $idsB], [$a->id, $idsB], [$a->id, $random], [(string) Str::uuid7(), $idsB]] as [$org, $ids]) {
            foreach ($this->routes($org, $ids) as $name => [$method, $path]) {
                if ($org === $a->id && ! Str::contains(Route::getRoutes()->getByName($name)->uri(), array_keys($ids))) {
                    continue; // collection légitime de A, couverte plus bas
                }
                $this->app->forgetScopedInstances();
                $response = $this->json($method, $path, $body = $this->bodies($a)[$name] ?? [], ['If-Match' => '"1"'], $body === [] ? JSON_FORCE_OBJECT : 0);
                $response->assertStatus(404);
                self::assertSame(['type', 'title', 'status', 'code', 'request_id'], array_keys($response->json()), $name);
                $count++;
            }
        }
        self::assertGreaterThan(50, $count);
        self::assertSame($before, $this->snapshot($b), 'données de B inchangées');
    }

    public function test_collections_and_body_references_stay_inside_the_tenant(): void
    {
        $a = $this->world->tenant('alpha');
        $b = $this->world->tenant('beta');
        $this->ids($b);
        $this->actingAs($a->owner);
        foreach (['applications' => 1, 'zones' => 1, 'pools' => 1, 'agents' => 0, 'jobs' => 0, 'connections' => 0, 'findings' => 0, 'machine-tokens' => 0, 'notifications' => 0, 'policy-exceptions' => 0, "applications/{$a->applicationId}/remediations" => 0] as $path => $expected) {
            self::assertStringNotContainsString($b->id, $this->getJson($a->url($path))->assertOk()->assertJsonCount($expected, 'data')->getContent());
        }
        $this->getJson($a->url('pools?zone_id='.$b->zoneId))->assertOk()->assertJsonCount(0, 'data');
        $this->postJson($a->url('pools'), ['zone_id' => $b->zoneId, 'name' => 'x', 'allowed_job_types' => []])->assertStatus(422);
        $this->postJson($a->url("applications/{$a->applicationId}/environments"), ['slug' => 'x', 'kind' => 'dev', 'zone_id' => $b->zoneId])->assertStatus(422);
        $this->postJson($a->url('applications'), ['slug' => 'x', 'name' => 'x', 'criticality' => 'low', 'owner_user_id' => $b->owner->id])->assertStatus(422);
        // L'organisation du corps est refusée : elle ne peut venir que de la route.
        $this->postJson($a->url('zones'), ['name' => 'x', 'network_mode' => 'airgap', 'organization_id' => $b->id])->assertStatus(422);
        // Même slug dans deux organisations : aucune collision révélatrice.
        $this->postJson($a->url('applications'), ['slug' => 'commun', 'name' => 'x', 'criticality' => 'low'])->assertCreated();
        $this->actingAs($b->owner)->postJson($b->url('applications'), ['slug' => 'commun', 'name' => 'x', 'criticality' => 'low'])->assertCreated();
    }

    public function test_every_role_gets_exactly_its_permissions_and_denials_are_audited(): void
    {
        $t = $this->world->tenant('alpha');
        $ids = $this->ids($t);
        foreach (Role::cases() as $role) {
            $user = $this->world->member($t, $role);
            foreach ($this->routes($t->id, $ids) as $name => [$method, $path]) {
                $ability = collect(Route::getRoutes()->getByName($name)->gatherMiddleware())->first(fn ($m) => is_string($m) && str_starts_with($m, 'can:'));
                $allowed = $role->allows(Permission::from(substr($ability, 4)));
                $this->app->forgetScopedInstances();
                // Corps invalide : un accès autorisé échoue en validation sans rien modifier, un refus reste 403.
                $status = $this->actingAs($user)->json($method, $path, $method === 'GET' ? [] : ['champ_inconnu' => 1])->getStatusCode();
                $accepted = $method === 'GET' ? 200 : (isset(app(Contracts::class)->operation($method, Route::getRoutes()->getByName($name)->uri())->requestBody) ? 422 : 400);
                self::assertSame($allowed ? $accepted : 403, $status, "{$role->value} {$name}");
            }
        }
        $viewer = World::root()->select("SELECT action FROM audit_logs WHERE outcome = 'denied' AND actor_id = ? ORDER BY action", [$user->id]);
        self::assertContains('applications.create', array_column($viewer, 'action'));
        self::assertContains('jobs.cancel', array_column($viewer, 'action'));
    }

    public function test_suspended_organization_and_removed_member_lose_access(): void
    {
        $t = $this->world->tenant('alpha');
        $viewer = $this->world->member($t, Role::Viewer);
        $agent = $this->world->agent($t);
        $this->actingAs($viewer)->getJson($t->url('overview'))->assertOk();
        World::root()->delete('DELETE FROM memberships WHERE user_id = ?', [$viewer->id]);
        $this->getJson($t->url('overview'))->assertStatus(404);
        World::root()->update("UPDATE organizations SET status = 'suspended' WHERE id = ?", [$t->id]);
        $this->actingAs($t->owner)->getJson($t->url('overview'))->assertStatus(403)->assertJsonPath('code', 'ORGANIZATION_SUSPENDED');
        $this->agentPost($agent['token'], 'jobs/claim', ['capacity' => 1, 'job_types' => ['diagnostic.ping'], 'capabilities' => [], 'supported_schema_versions' => [1], 'wait_seconds' => 0], 401);
    }

    public function test_anonymous_access_is_refused_everywhere(): void
    {
        $t = $this->world->tenant('alpha');
        foreach ($this->routes($t->id, $this->ids($t)) as [$method, $path]) {
            $this->json($method, $path)->assertStatus(401);
        }
    }
}
