<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Identity\Role;
use Illuminate\Support\Facades\Artisan;
use Tests\Support\Report;
use Tests\Support\RunsEvaluations;
use Tests\Support\SbomReport;
use Tests\Support\SignedBundle;
use Tests\Support\Tenant;
use Tests\Support\World;
use Tests\TestCase;

/** Plan de maintenance : ce qu'il faut faire, pourquoi, et ce que l'on ne sait pas. */
final class MaintenancePlanTest extends TestCase
{
    use RunsEvaluations;

    private Tenant $t;

    protected function setUp(): void
    {
        parent::setUp();
        World::root()->statement('TRUNCATE bundles CASCADE');
        $this->t = $this->world->tenant('alpha');
    }

    /** @param list<array<string, mixed>> $products */
    private function catalogue(array $products, int $sequence = 1): void
    {
        $bundle = new SignedBundle($sequence, $products);
        file_put_contents($archive = tempnam(sys_get_temp_dir(), 'b'), $bundle->archive());
        file_put_contents($keys = tempnam(sys_get_temp_dir(), 'k'), json_encode(['synthetic-key' => base64_encode($bundle->public)]));
        self::assertSame(0, $this->asMigrator(fn () => Artisan::call('guardian:bundle:import', ['archive' => $archive, '--keys' => $keys])), Artisan::output());
    }

    private static function day(int $offset): string
    {
        return gmdate('Y-m-d', time() + $offset * 86400);
    }

    public function test_an_application_without_evidence_is_never_presented_as_healthy(): void
    {
        $this->refresh($this->t);
        $plan = $this->plan($this->t);
        self::assertEqualsCanonicalizing(['no_repository', 'production_unknown'], array_column($plan['not_evaluated'], 'code'));
        self::assertSame(['provide_evidence', 'provide_evidence'], array_column($plan['actions'], 'kind'));
        self::assertGreaterThan(0, $plan['summary']['not_evaluated']);
    }

    public function test_priorities_follow_exposure_then_severity(): void
    {
        $this->environment($this->t);
        $r = $this->repository($this->t);
        $critical = ['severity' => 'critical'];
        $report = Report::make()->library('lodash')->library('axios')->library('left-pad')->cve('CVE-2026-0001', override: $critical)->cve('CVE-2026-0002', override: ['fixed_versions' => ['1.2.0']])->cve('CVE-2026-0003', 'axios')->cve('CVE-2026-0004', 'left-pad', ['severity' => 'low', 'fixed_versions' => []])->secret();
        $this->scan($r, $report);
        $this->refresh($this->t);
        $plan = $this->plan($this->t);

        // Production inconnue : une faille critique se traite comme si elle y était.
        $lodash = self::actionNamed($plan, 'upgrade_package', 'lodash');
        self::assertSame(['now', 2, 'eligible', 'critical'], [$lodash['horizon'], $lodash['vulnerabilities'], $lodash['eligibility'], $lodash['severity']]);
        self::assertEquals(['from' => ['1.0.0'], 'to' => '1.2.0', 'complete' => true, 'major' => false], array_intersect_key($lodash['target'], ['from' => 0, 'to' => 0, 'complete' => 0, 'major' => 0]), 'une seule action, une cible qui corrige tout');
        self::assertContains('production_unknown', $lodash['rules']);
        self::assertSame('soon', self::actionNamed($plan, 'upgrade_package', 'axios')['horizon']);
        $pad = self::actionNamed($plan, 'upgrade_package', 'left-pad');
        self::assertSame(['later', 'no_fix_known', null], [$pad['horizon'], $pad['eligibility'], $pad['target']['to']]);
        $secret = self::actionNamed($plan, 'replace_secret');
        self::assertSame(['now', 'human_only', ['revocation_not_verified']], [$secret['horizon'], $secret['eligibility'], $secret['limits']]);
        $priorities = array_map(fn (array $a) => [['now' => 0, 'soon' => 1, 'later' => 2][$a['horizon']], -$a['priority']], $plan['actions']);
        $sorted = $priorities;
        sort($sorted);
        self::assertSame($sorted, $priorities);

        // Détail : preuves accessibles, constat par constat.
        $detail = $this->getJson($this->t->url("maintenance-actions/{$lodash['id']}"))->assertOk()->json('data');
        self::assertSame(['CVE-2026-0001', 'CVE-2026-0002'], array_column($detail['problems'], 'advisory'));
        $this->getJson($this->t->url("findings/{$detail['problems'][0]['finding_id']}"))->assertOk();

        // Déployée en production : la faille haute devient immédiate.
        $this->attest($this->ciToken($this->t), 'prod', [['component' => 'api', 'commit' => $report->commit]]);
        $this->refresh($this->t);
        $axios = self::actionNamed($this->plan($this->t), 'upgrade_package', 'axios');
        self::assertSame('now', $axios['horizon']);
        self::assertSame(['code', 'environment'], array_column($axios['places'], 'scope'));
        self::assertContains('exposed_in_production', $axios['rules']);
    }

    public function test_an_action_keeps_its_identity_until_the_problem_disappears(): void
    {
        $r = $this->repository($this->t);
        $this->scan($r, Report::make()->at('a1')->library('lodash')->cve('CVE-2026-0001'));
        $this->refresh($this->t);
        $id = self::actionNamed($this->plan($this->t), 'upgrade_package')['id'];
        $this->scan($r, Report::make()->at('a2')->library('lodash')->cve('CVE-2026-0001')->cve('CVE-2026-0005'));
        $this->refresh($this->t);
        self::assertSame([$id, 2], [self::actionNamed($this->plan($this->t), 'upgrade_package')['id'], self::actionNamed($this->plan($this->t), 'upgrade_package')['vulnerabilities']]);
        // Analyse partielle qui ne voit plus rien : l'action reste, avec sa limite.
        $this->scan($r, Report::make()->at('a3')->library('lodash')->scanner('trivy', ['status' => 'partial', 'error_code' => 'PARTIAL_COVERAGE', 'coverage' => ['ecosystems' => [], 'unsupported' => []]]));
        $this->refresh($this->t);
        $kept = self::actionNamed($this->plan($this->t), 'upgrade_package');
        self::assertSame($id, $kept['id'] ?? null);
        self::assertNotSame([], $kept['limits']);
        $this->scan($r, Report::make()->at('a4')->library('lodash', '1.0.1'));
        $this->refresh($this->t);
        self::assertSame($id, self::actionNamed($this->plan($this->t), 'upgrade_package', null, 'completed')['id']);
    }

    public function test_support_states_come_from_dates_and_never_from_guesses(): void
    {
        $this->catalogue([
            SignedBundle::product('nodejs', 'Node.js', ['18' => self::day(-200), '20' => self::day(-1), '22' => self::day(60), '24' => self::day(300), '26' => self::day(900)]),
            SignedBundle::product('php', 'PHP', ['8.1' => self::day(-30), '8.4' => null]),
        ]);
        $r = $this->repository($this->t);
        $platform = fn (Report $x, string $n, string $v): Report => (function () use ($x, $n, $v) {
            $x->components[] = ['kind' => 'component', 'type' => 'platform', 'ecosystem' => 'runtime', 'name' => $n, 'version' => $v, 'locations' => ['.']];

            return $x;
        })();
        $report = Report::make();
        foreach ([['node', '20.11.1'], ['node', '22'], ['node', '24-alpine'], ['node', '26.1.0'], ['node', '>=20'], ['node', '99'], ['php', '8.1.2'], ['php', '8.4'], ['cobol', '1.0']] as [$n, $v]) {
            $platform($report, $n, $v);
        }
        $this->scan($r, $report);
        $this->refresh($this->t);
        $plan = $this->plan($this->t);
        $state = array_column(array_map(fn (array $s) => [$s['product'].' '.$s['version'], [$s['state'], $s['reason']]], $plan['support']), 1, 0);
        ksort($state);
        self::assertSame([
            'cobol 1.0' => ['unknown', 'product_unknown'], 'nodejs 20.11.1' => ['ended', null], 'nodejs 22' => ['ending', null], 'nodejs 24-alpine' => ['ending', null], 'nodejs 26.1.0' => ['supported', null],
            'nodejs 99' => ['unknown', 'cycle_unknown'], 'nodejs >=20' => ['unknown', 'version_range'], 'php 8.1.2' => ['ended', null], 'php 8.4' => ['unknown', 'date_unknown'],
        ], $state);
        $horizons = array_column(array_map(fn (array $a) => [$a['target']['from'][0], $a['horizon']], array_filter($plan['actions'], fn (array $a) => $a['kind'] === 'upgrade_runtime')), 1, 0);
        ksort($horizons);
        self::assertSame(['20.11.1' => 'now', 22 => 'soon', '24-alpine' => 'later', '8.1.2' => 'now'], $horizons);
        self::assertSame('runtime_change', self::actionNamed($plan, 'upgrade_runtime')['eligibility']);
        self::assertCount(4, array_filter($plan['not_evaluated'], fn (array $g) => $g['code'] === 'support_unknown'));

        // Catalogue périmé : une fin passée reste vraie, le reste redevient inconnu.
        World::root()->update("UPDATE bundles SET issued_at = clock_timestamp() - interval '90 days', expires_at = clock_timestamp() - interval '1 day'");
        $this->refresh($this->t);
        $state = array_column(array_map(fn (array $s) => [$s['product'].' '.$s['version'], $s['state']], $this->plan($this->t)['support']), 1, 0);
        self::assertSame(['ended', 'unknown', 'unknown'], [$state['nodejs 20.11.1'], $state['nodejs 22'], $state['nodejs 26.1.0']]);
    }

    public function test_without_a_catalogue_every_support_date_is_unknown(): void
    {
        $report = Report::make();
        $report->components[] = ['kind' => 'component', 'type' => 'platform', 'ecosystem' => 'runtime', 'name' => 'node', 'version' => '16', 'locations' => ['.']];
        $this->scan($this->repository($this->t), $report);
        $this->refresh($this->t);
        self::assertSame([['unknown', 'catalogue_missing']], array_map(fn (array $s) => [$s['state'], $s['reason']], $this->plan($this->t)['support']));
    }

    public function test_a_platform_lost_from_a_partial_inventory_is_kept(): void
    {
        $this->catalogue([SignedBundle::product('debian', 'Debian', ['11' => self::day(-10)])]);
        $this->environment($this->t);
        $token = $this->ciToken($this->t);
        $agent = $this->evaluator($this->t);
        foreach (['v1' => (new SbomReport)->platform('debian', '11'), 'v2' => new SbomReport] as $v => $report) {
            $this->importSbom($token, self::digest($v), "{\"SYNTHETIC\":\"{$v}\"}");
            $report->document['subject']['digest'] = self::digest($v);
            if ($v === 'v2') {
                $report->document['generator'] = null;
            }
            $this->evaluate($this->t, $agent, $report);
            $this->attest($token, 'prod', [['component' => 'api', 'image' => 'registre.synthetic.test/api', 'digest' => self::digest($v)]]);
            $this->refresh($this->t);
            self::assertSame(['ended'], array_column($this->plan($this->t)['support'], 'state'), $v);
        }
    }

    public function test_reading_the_plan_is_allowed_to_viewers_but_declaring_is_not(): void
    {
        $environment = $this->environment($this->t);
        $viewer = $this->world->member($this->t, Role::Viewer);
        $this->actingAs($viewer)->getJson($this->t->url("applications/{$this->t->applicationId}/maintenance"))->assertOk();
        $this->postJson($this->t->url("applications/{$this->t->applicationId}/deployments"), ['environment_id' => $environment, 'resources' => [['component' => 'api', 'commit' => str_repeat('a', 40)]]])->assertStatus(403);
    }
}
