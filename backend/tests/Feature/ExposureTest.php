<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Watch\Watcher;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\Report;
use Tests\Support\RunsEvaluations;
use Tests\Support\SbomReport;
use Tests\Support\Tenant;
use Tests\Support\World;
use Tests\TestCase;

/** AC-20 et AC-21 : code, artefact et exécution restent distincts ; une perte de preuve ne corrige jamais rien. */
final class ExposureTest extends TestCase
{
    use RunsEvaluations;

    private Tenant $t;

    private string $token;

    /** @var array{agent_id: string, token: string} */
    private array $agent;

    private string $prod;

    protected function setUp(): void
    {
        parent::setUp();
        $this->t = $this->world->tenant('alpha');
        $this->prod = $this->environment($this->t);
        $this->token = $this->ciToken($this->t);
        $this->agent = $this->evaluator($this->t);
    }

    private function release(string $version, SbomReport $report): void
    {
        $this->importSbom($this->token, self::digest($version), "{\"SYNTHETIC\":\"{$version}\"}");
        $report->document['subject']['digest'] = self::digest($version);
        $this->evaluate($this->t, $this->agent, $report);
        $this->deploy($version);
    }

    private function deploy(string $version): void
    {
        $this->attest($this->token, 'prod', [['component' => 'api', 'image' => 'registre.synthetic.test/api', 'digest' => self::digest($version)]]);
        $this->refresh($this->t);
    }

    /** @return list<array{string, ?string}> état et motif, par avis */
    private function exposures(): array
    {
        $out = [];
        foreach ($this->actingAs($this->t->owner)->getJson($this->t->url("applications/{$this->t->applicationId}/exposures"))->assertOk()->json('data') as $e) {
            $out[$e['advisory']] = [$e['status'], $e['reason']];
        }
        ksort($out);

        return $out;
    }

    public function test_a_corrected_and_deployed_version_closes_the_exposure(): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000')->cve('CVE-2026-1001', 'zlib'));
        self::assertSame(['CVE-2026-1000' => ['open', null], 'CVE-2026-1001' => ['open', null]], $this->exposures());
        $this->release('v2', (new SbomReport)->cve('CVE-2026-1001', 'zlib'));
        self::assertSame(['CVE-2026-1000' => ['closed', null], 'CVE-2026-1001' => ['open', null]], $this->exposures());
        // Retour arrière : le risque revient avec l'ancienne version.
        $this->deploy('v1');
        self::assertSame(['open', null], $this->exposures()['CVE-2026-1000']);
    }

    public function test_an_imported_but_not_deployed_fix_changes_nothing(): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000'));
        $this->importSbom($this->token, self::digest('v2'), '{"SYNTHETIC":"v2"}');
        $this->evaluate($this->t, $this->agent, new SbomReport(self::digest('v2')));
        self::assertSame(['CVE-2026-1000' => ['open', null]], $this->exposures());
    }

    /** @return array<string, array{\Closure(SbomReport): void, string}> */
    public static function degradations(): array
    {
        return [
            'générateur non qualifié' => [function (SbomReport $r): void {
                $r->document['generator']['version'] = '9.9.9';
            }, 'coverage_partial'],
            'générateur inconnu' => [function (SbomReport $r): void {
                $r->document['generator'] = null;
            }, 'coverage_partial'],
            'format non qualifié' => [function (SbomReport $r): void {
                $r->document['spec_version'] = '1.5';
            }, 'coverage_partial'],
            'système non qualifié' => [function (SbomReport $r): void {
                $r->document['system'] = ['name' => 'rhel', 'version' => '9'];
            }, 'coverage_partial'],
            'paquets non évalués' => [function (SbomReport $r): void {
                $r->ecosystems['deb'] = ['ecosystem' => 'deb', 'packages' => 10, 'not_evaluated' => 2, 'reasons' => ['source_package_missing']];
            }, 'coverage_partial'],
            'écosystème absent et non qualifié' => [function (SbomReport $r): void {
                $r->ecosystems = [];
                $r->document['system'] = null;
            }, 'ecosystem_not_covered'],
            'outil en erreur' => [function (SbomReport $r): void {
                $r->scanner = ['name' => 'trivy', 'version' => '0.77.0', 'status' => 'error', 'error_code' => 'SCANNER_FAILED'];
            }, 'evaluation_failed'],
            'outil partiel' => [function (SbomReport $r): void {
                $r->scanner['status'] = 'partial';
                $r->scanner['error_code'] = 'PARTIAL_COVERAGE';
            }, 'coverage_partial'],
            'outil plus ancien' => [function (SbomReport $r): void {
                $r->scanner['version'] = '0.70.0';
            }, 'scanner_older'],
            'base plus ancienne' => [function (SbomReport $r): void {
                $r->scanner['knowledge']['updated_at'] = gmdate('Y-m-d\TH:i:s\Z', time() - 86400);
            }, 'knowledge_older'],
            'base périmée' => [function (SbomReport $r): void {
                $r->scanner['knowledge']['updated_at'] = gmdate('Y-m-d\TH:i:s\Z', time() - 20 * 86400);
                $r->scanner['knowledge']['stale'] = true;
            }, 'knowledge_stale'],
        ];
    }

    /** @param \Closure(SbomReport): void $degrade */
    #[DataProvider('degradations')]
    public function test_loss_of_coverage_never_closes_an_exposure(\Closure $degrade, string $reason): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000'));
        $degrade($report = new SbomReport);
        $this->release('v2', $report);
        self::assertSame(['CVE-2026-1000' => ['open', $reason]], $this->exposures());
        self::assertNotNull(self::actionNamed($this->plan($this->t), 'upgrade_system', 'api'), 'l\'action reste au plan');
    }

    public function test_a_version_without_inventory_keeps_exposures_open(): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000'));
        $this->deploy('inconnue');
        self::assertSame(['CVE-2026-1000' => ['open', 'version_not_evaluated']], $this->exposures());
        self::assertContains('version_without_inventory', array_column($this->plan($this->t)['not_evaluated'], 'code'));
        $this->importSbom($this->token, self::digest('inconnue'), '{"SYNTHETIC":"x"}');
        $this->refresh($this->t);
        self::assertSame(['CVE-2026-1000' => ['open', 'evaluation_pending']], $this->exposures());
    }

    public function test_same_artifact_described_differently_is_not_a_fix_but_a_withdrawn_advisory_is(): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000'));
        // Une seconde SBOM du même digest « oublie » la faille : un artefact immuable ne se corrige pas.
        $this->importSbom($this->token, self::digest('v1'), '{"SYNTHETIC":"autre description"}');
        $this->evaluate($this->t, $this->agent, new SbomReport(self::digest('v1')));
        self::assertSame(['CVE-2026-1000' => ['open', 'same_artifact']], $this->exposures());
    }

    public function test_an_advisory_withdrawn_from_a_newer_base_closes_the_exposure(): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000'));
        $newer = gmdate('Y-m-d\TH:i:s\Z', time() - 60);
        $this->beat($this->agent['token'], $newer, 'synthetic-db-2');
        app()->forgetScopedInstances();
        app(Watcher::class)->run();
        $this->evaluate($this->t, $this->agent, new SbomReport(self::digest('v1'), $newer));
        self::assertSame(['CVE-2026-1000' => ['closed', null]], $this->exposures());
    }

    public function test_declaration_never_overrides_an_attestation(): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000'));
        $this->importSbom($this->token, self::digest('v2'), '{"SYNTHETIC":"v2"}');
        $this->evaluate($this->t, $this->agent, new SbomReport(self::digest('v2')));
        $v2 = [['component' => 'api', 'image' => 'registre.synthetic.test/api', 'digest' => self::digest('v2')]];
        $this->declareDeployment($this->t, $this->prod, $v2);
        $plan = $this->plan($this->t);
        self::assertSame('divergent', $plan['environments'][0]['state']);
        self::assertSame(['ci_attested', 'declared'], array_column($plan['environments'][0]['services'], 'evidence'));
        self::assertSame('open', $this->exposures()['CVE-2026-1000'][0]);
        $this->getJson($this->t->url("applications/{$this->t->applicationId}"))->assertJsonPath('data.runtime', 'divergent');
        $this->getJson($this->t->url('applications'))->assertJsonPath('data.0.runtime', 'divergent');
        // L'attestation suivante tranche.
        $this->attest($this->token, 'prod', $v2);
        $this->refresh($this->t);
        self::assertSame(['CVE-2026-1000' => ['closed', null]], $this->exposures());
        $this->getJson($this->t->url("applications/{$this->t->applicationId}"))->assertJsonPath('data.runtime', 'ci_attested');
    }

    public function test_a_removed_component_closes_its_exposures_only_with_sufficient_evidence(): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000'));
        $this->declareDeployment($this->t, $this->prod, [['component' => 'api', 'removed' => true]]);
        self::assertSame('open', $this->exposures()['CVE-2026-1000'][0], 'une déclaration ne retire pas un composant attesté');
        $this->attest($this->token, 'prod', [['component' => 'api', 'removed' => true]]);
        $this->refresh($this->t);
        self::assertSame(['CVE-2026-1000' => ['closed', null]], $this->exposures());
    }

    public function test_a_late_deployment_report_does_not_rewrite_the_present(): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000'));
        $this->release('v2', new SbomReport);
        $this->attest($this->token, 'prod', [['component' => 'api', 'image' => 'registre.synthetic.test/api', 'digest' => self::digest('v1')]], body: ['deployed_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 86400)]);
        $this->refresh($this->t);
        self::assertSame(['CVE-2026-1000' => ['closed', null]], $this->exposures());
    }

    public function test_code_fixed_but_not_deployed_asks_for_a_deployment(): void
    {
        $r = $this->repository($this->t);
        $old = str_pad('a1', 40, '0');
        $this->scan($r, Report::make()->at('a1')->library('lodash')->cve('CVE-2026-0001', override: ['severity' => 'critical']));
        $this->attest($this->token, 'prod', [['component' => 'api', 'commit' => $old]]);
        $this->refresh($this->t);
        self::assertSame(['CVE-2026-0001' => ['open', null]], $this->exposures());
        self::assertSame('now', self::actionNamed($this->plan($this->t), 'upgrade_package', 'lodash')['horizon']);

        $this->scan($r, Report::make()->at('b2')->library('lodash', '1.0.1'));
        $this->refresh($this->t);
        $plan = $this->plan($this->t);
        self::assertSame(['CVE-2026-0001' => ['open', null]], $this->exposures(), 'corrigé dans le code, toujours exposé en production');
        self::assertNull(self::actionNamed($plan, 'upgrade_package', 'lodash'));
        $redeploy = self::actionNamed($plan, 'redeploy', 'api');
        self::assertSame(['now', 'deployment_required'], [$redeploy['horizon'], $redeploy['eligibility']]);
        self::assertFalse($plan['environments'][0]['services'][0]['matches_source']);

        $this->attest($this->token, 'prod', [['component' => 'api', 'commit' => str_pad('b2', 40, '0')]]);
        $this->refresh($this->t);
        self::assertSame(['CVE-2026-0001' => ['closed', null]], $this->exposures());
        self::assertNotNull(self::actionNamed($this->plan($this->t), 'redeploy', 'api', 'completed'));
    }

    public function test_a_package_shipped_with_the_image_asks_for_a_new_image_not_a_redeployment(): void
    {
        $r = $this->repository($this->t);
        $this->scan($r, Report::make()->at('a1')->library('lodash')->library('tar', '7.0.0'));
        // tar 6.2.1 vient du npm de l'image ; lodash 1.0.0 vient du code, corrigé depuis.
        $this->scan($r, Report::make()->at('b2')->library('lodash', '1.0.1')->library('tar', '7.0.0'));
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000')->cve('CVE-2026-2000', 'tar', 'high', 'npm', '6.2.1', ['7.0.0'])->cve('CVE-2026-3000', 'lodash', 'high', 'npm', '1.0.0', ['1.0.1']));
        $plan = $this->plan($this->t);
        $advisories = fn (string $kind): array => array_column($this->actingAs($this->t->owner)->getJson($this->t->url('maintenance-actions/'.self::actionNamed($plan, $kind, 'api')['id']))->assertOk()->json('data.problems'), 'advisory');
        self::assertEqualsCanonicalizing(['CVE-2026-1000', 'CVE-2026-2000'], $advisories('upgrade_system'));
        self::assertSame(['CVE-2026-3000'], $advisories('redeploy'));
        self::assertNull(self::actionNamed($plan, 'upgrade_package', 'tar'));
    }

    public function test_reconciliation_is_idempotent(): void
    {
        $this->release('v1', (new SbomReport)->cve('CVE-2026-1000'));
        $state = fn (): string => json_encode(World::root()->select('SELECT * FROM exposures ORDER BY id')).json_encode(World::root()->select('SELECT id, action_key, status, first_seen_at FROM maintenance_actions ORDER BY id')).json_encode(World::root()->select('SELECT * FROM notification_events ORDER BY id'));
        $before = $state();
        $this->refresh($this->t);
        $this->refresh($this->t);
        self::assertSame($before, $state());
    }

    public function test_an_agent_knowledge_base_cannot_come_from_the_future(): void
    {
        $this->beat($this->agent['token'], gmdate('Y-m-d\TH:i:s\Z', time() + 10 * 86400));
        self::assertNull(World::root()->selectOne('SELECT knowledge_at FROM agents WHERE id = ?', [$this->agent['agent_id']])->knowledge_at);
        $this->importSbom($this->token, self::digest('v1'));
        self::assertSame(['rejected', 'KNOWLEDGE_DATE_INVALID'], array_values((array) array_intersect_key((array) $this->evaluate($this->t, $this->agent, new SbomReport(self::digest('v1'), gmdate('Y-m-d\TH:i:s\Z', time() + 10 * 86400))), ['status' => 0, 'error_code' => 0])));
        // Le document n'est pas en cause, mais rien n'a pu être conclu.
        self::assertSame('received', World::root()->selectOne('SELECT status FROM evidence_imports')->status);
        self::assertSame(0, World::root()->selectOne('SELECT count(*) AS n FROM exposures')->n);
    }
}
