<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Infrastructure\Persistence\Outbox;
use App\Infrastructure\Storage\ArtifactStorage;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\Race;
use Tests\Support\Report;
use Tests\Support\Repository;
use Tests\Support\RunsScans;
use Tests\Support\Tenant;
use Tests\Support\World;
use Tests\TestCase;

/** Phase 3 : AC-09, AC-10 et section 9.4, sur un vrai PostgreSQL. */
final class InventoryTest extends TestCase
{
    use RunsScans;

    private Tenant $a;

    private Repository $r;

    protected function setUp(): void
    {
        parent::setUp();
        $this->a = $this->world->tenant('alpha');
        $this->r = $this->repository($this->a);
    }

    private function rows(string $from, array $bindings = []): int
    {
        return (int) World::root()->selectOne("SELECT count(*) AS n FROM {$from}", $bindings)->n;
    }

    /** @return array<string, string> statut et dernière conclusion par règle */
    private function states(): array
    {
        return array_column(array_map(fn (object $f) => [$f->rule_id, $f->status.'/'.$f->latest_state.($f->latest_reason === null ? '' : ":{$f->latest_reason}")],
            World::root()->select('SELECT rule_id, status, latest_state, latest_reason FROM findings ORDER BY rule_id, source_ref')), 1, 0);
    }

    // ------------------------------------------------------------------ AC-09 : enregistrement

    public function test_ac09_inventory_and_findings_are_bound_to_the_commit(): void
    {
        $scan = $this->scan($this->r, Report::make()->library('lodash')->library('node', '24', 'platform')->cve('GHSA-aaaa-bbbb-cccc', override: ['aliases' => ['CVE-2026-0001']])->secret());
        self::assertSame(['ingested', 'partial', null], [$scan->status, $scan->completeness, $scan->error_code]);
        $this->actingAs($this->a->owner);
        $detail = $this->getJson($this->a->url("scans/{$scan->id}"))->assertOk()->json('data');
        self::assertEquals(['libraries' => 1, 'platforms' => 1, 'cve' => 1, 'secret' => 1, 'new' => 2, 'resolved' => 0, 'unknown' => 0], $detail['counts']);
        // Trois notions distinctes : mission réussie, analyse partielle, conformité non évaluée.
        self::assertSame(['succeeded', 'partial', 'not_evaluated'], [$detail['job_status'], $detail['completeness'], $detail['compliance']]);
        self::assertSame(['syft', 'trivy', 'gitleaks', 'eol'], array_column($detail['scanners'], 'name'));
        self::assertSame('0123456789abcdef0123456789abcdef01234567', $detail['commit']);

        $findings = $this->getJson($this->a->url('findings'))->assertOk()->json('data');
        self::assertSame(['CVE-2026-0001', 'generic-api-key'], array_column($findings, 'rule_id'), 'la CVE déclarée en alias est l\'identifiant canonique');
        self::assertSame([['GHSA-aaaa-bbbb-cccc'], ['1.0.1'], 'open', 'present'], [$findings[0]['aliases'], $findings[0]['fixed_versions'], $findings[0]['status'], $findings[0]['last_state']]);
        self::assertSame('unknown', $findings[1]['severity']);
        $components = $this->getJson($this->a->url("applications/{$this->a->applicationId}/components"))->assertOk()->json('data');
        self::assertSame(['lodash', 'node'], array_column($components, 'name'));
        self::assertSame([1, 0], array_column($components, 'open_findings'));
        $snapshot = $this->getJson($this->a->url("applications/{$this->a->applicationId}/snapshots"))->assertOk()->assertJsonCount(1, 'data')->json('data.0');
        self::assertSame(2, $snapshot['components']);
        self::assertSame(Report::SBOM, $this->get($this->a->url("artifacts/{$snapshot['sbom_artifact_id']}/download"))->assertOk()->streamedContent());
        $observation = $this->getJson($this->a->url("findings/{$findings[0]['id']}/observations"))->assertOk()->assertJsonCount(1, 'data')->json('data.0');
        self::assertSame([$scan->id, '0.77.0', 'present'], [$observation['scan_id'], $observation['scanner_version'], $observation['state']]);
        $application = $this->getJson($this->a->url("applications/{$this->a->applicationId}"))->json('data');
        self::assertSame(['partial', 'not_observed', 'not_observed', 'not_evaluated'], [$application['source']['state'], $application['build'], $application['runtime'], $application['compliance']]);
    }

    public function test_replays_and_identical_scans_create_no_duplicate(): void
    {
        $report = fn () => Report::make()->library('lodash')->library('lodash')->cve('CVE-2026-0001')->cve('CVE-2026-0001')->secret();
        $lease = $this->begin($this->r);
        $this->finish($this->r, $lease, $report());
        $event = World::root()->selectOne('SELECT id FROM outbox_events WHERE published_at IS NULL')->id;
        $results = Race::run(4, fn () => app(Outbox::class)->publish($this->a->id, $event));
        self::assertSame(1, count(array_filter($results, fn ($r) => $r === true)), json_encode($results));
        World::root()->update('UPDATE outbox_events SET published_at = NULL'); // message rejoué après coup
        $this->ingest($this->a);
        self::assertSame([1, 1, 2, 2, 4], [$this->rows('snapshots'), $this->rows('snapshot_components'), $this->rows('findings'), $this->rows('finding_observations'), $this->rows('scan_runs')]);

        // Nouvelle analyse du même commit : historique complété, aucune preuve réécrite ni dupliquée.
        $this->scan($this->r, $report());
        self::assertSame([1, 1, 2, 4, 8, 2], [$this->rows('snapshots'), $this->rows('snapshot_components'), $this->rows('findings'), $this->rows('finding_observations'), $this->rows('scan_runs'), $this->rows('scans')]);
    }

    public function test_concurrent_scans_of_one_organization_are_all_recorded(): void
    {
        $others = array_map(fn (int $i) => $this->repository($this->a, (string) $i), [1, 2, 3]);
        $leases = [];
        foreach ([$this->r, ...$others] as $r) {
            $leases[] = [$r, $this->begin($r)];
        }
        $report = Report::make();
        foreach (range(1, 300) as $i) {
            $report->library("lib-{$i}")->cve('CVE-2026-'.(1000 + $i), "lib-{$i}");
        }
        foreach ($leases as [$r, $lease]) {
            $this->finish($r, $lease, $report);
        }
        $events = array_column(World::root()->select('SELECT id FROM outbox_events WHERE published_at IS NULL'), 'id');
        Race::run(4, function (int $i) use ($events): bool {
            for ($try = 0; $try < 200 && ! app(Outbox::class)->publish($this->a->id, $events[$i]); $try++) {
                usleep(20_000);
            }

            return true;
        });
        self::assertSame([4, 300, 1200, 300], [$this->rows("scans WHERE status = 'ingested'"), $this->rows('components'), $this->rows('findings'), $this->rows('vulnerabilities')]);
    }

    public function test_evidence_is_immutable_for_the_application_role(): void
    {
        $this->scan($this->r, Report::make()->library('lodash')->cve('CVE-2026-0001'));
        foreach (['snapshots', 'components', 'snapshot_components', 'sboms', 'scan_runs', 'finding_observations'] as $table) {
            foreach (["UPDATE {$table} SET organization_id = organization_id", "DELETE FROM {$table}"] as $sql) {
                try {
                    $this->world->in($this->a->id, fn () => DB::statement($sql));
                    self::fail("accepté : {$sql}");
                } catch (QueryException $e) {
                    self::assertSame('42501', $e->getCode(), $sql);
                }
            }
        }
        // Filet en base : un constat ne peut pas être résolu sans absence constatée.
        $this->expectException(QueryException::class);
        $this->world->in($this->a->id, fn () => DB::statement("UPDATE findings SET status = 'resolved', resolved_at = now()"));
    }

    // ------------------------------------------------------------------ section 9.4 : résolution

    public function test_finding_is_resolved_only_by_a_complete_newer_scan_and_reopens(): void
    {
        $this->scan($this->r, Report::make()->cve('CVE-2026-0001')->secret());
        $second = $this->scan($this->r, Report::make()->at('bb'));
        self::assertSame(['CVE-2026-0001' => 'resolved/absent', 'generic-api-key' => 'resolved/absent'], $this->states());
        self::assertSame(2, json_decode($second->counts)->resolved);
        $this->scan($this->r, Report::make()->at('cc')->cve('CVE-2026-0001'));
        self::assertSame(['CVE-2026-0001' => 'open/present', 'generic-api-key' => 'resolved/absent'], $this->states());
        $id = World::root()->selectOne("SELECT id FROM findings WHERE class = 'cve'")->id;
        $history = $this->actingAs($this->a->owner)->getJson($this->a->url("findings/{$id}/observations"))->json('data');
        self::assertSame(['present', 'absent', 'present'], array_column($history, 'state'));
    }

    /** @return iterable<string, array{\Closure(Report): mixed, string}> */
    public static function insufficient(): iterable
    {
        yield 'scanner en panne' => [fn (Report $r) => $r->scanner('trivy', ['status' => 'error', 'error_code' => 'SCANNER_FAILED'])->warn('trivy_not_completed'), 'scanner_error'];
        yield 'scanner absent du résultat' => [function (Report $r): void {
            unset($r->scanners['trivy']);
        }, 'scanner_error'];
        yield 'écosystème non pris en charge' => [fn (Report $r) => $r->scanner('trivy', ['coverage' => ['ecosystems' => [], 'unsupported' => ['npm']]]), 'coverage_partial'];
        yield 'verrou non lu' => [fn (Report $r) => $r->warn('lockfile_not_analysed'), 'coverage_partial'];
        yield 'contenu masqué' => [fn (Report $r) => $r->warn('submodule_skipped'), 'coverage_partial'];
        yield 'base déclarée périmée' => [fn (Report $r) => $r->scanner('trivy', ['knowledge' => ['stale' => true] + $r->scanners['trivy']['knowledge']]), 'coverage_partial'];
        yield 'base périmée non déclarée' => [fn (Report $r) => $r->scanner('trivy', ['knowledge' => ['updated_at' => '2020-01-01T00:00:00Z'] + $r->scanners['trivy']['knowledge']]), 'coverage_partial'];
        yield 'base non identifiée' => [function (Report $r): void {
            unset($r->scanners['trivy']['knowledge']);
        }, 'coverage_partial'];
        yield 'base plus ancienne' => [fn (Report $r) => $r->scanner('trivy', ['knowledge' => ['updated_at' => gmdate('Y-m-d\TH:i:s\Z', time() - 86400)] + $r->scanners['trivy']['knowledge']]), 'knowledge_older'];
        yield 'scanner plus ancien' => [fn (Report $r) => $r->scanner('trivy', ['version' => '0.9.9']), 'scanner_older'];
        yield 'version non comparable' => [fn (Report $r) => $r->scanner('trivy', ['version' => 'dev']), 'scanner_older'];
    }

    /** AC-10 : aucune de ces analyses, sans CVE, ne permet de conclure. */
    #[DataProvider('insufficient')]
    public function test_ac10_insufficient_scan_never_resolves(\Closure $degrade, string $reason): void
    {
        $this->scan($this->r, Report::make()->cve('CVE-2026-0001'));
        $degrade($report = Report::make()->at('bb'));
        $scan = $this->scan($this->r, $report);
        self::assertSame('ingested', $scan->status, (string) $scan->error_code);
        self::assertSame(['CVE-2026-0001' => "open/unknown:{$reason}"], $this->states());
        self::assertSame(1, json_decode($scan->counts)->unknown);
        $finding = $this->actingAs($this->a->owner)->getJson($this->a->url('findings'))->json('data.0');
        self::assertSame(['open', 'unknown', $reason], [$finding['status'], $finding['last_state'], $finding['last_reason']]);
        // Une analyse suffisante conclut ensuite.
        $this->scan($this->r, Report::make()->at('cc'));
        self::assertSame(['CVE-2026-0001' => 'resolved/absent'], $this->states());
    }

    public function test_unrecognised_ecosystem_is_not_resolved_by_silence(): void
    {
        $conan = ['ecosystem' => 'conan', 'name' => 'zlib', 'version' => '1.0.0'];
        $this->scan($this->r, Report::make()->cve('CVE-2026-0002', override: ['component' => $conan, 'location' => 'conan.lock']));
        $this->scan($this->r, Report::make()->at('bb'));
        self::assertSame(['CVE-2026-0002' => 'open/unknown:ecosystem_not_covered'], $this->states());
    }

    public function test_another_branch_or_application_never_resolves(): void
    {
        $this->scan($this->r, Report::make()->cve('CVE-2026-0001'));
        $this->scan($this->r, Report::make()->at('bb'), 'refs/heads/correctif');
        self::assertSame(['CVE-2026-0001' => 'open/present'], $this->states());
    }

    public function test_late_result_never_replaces_a_newer_state(): void
    {
        $old = $this->begin($this->r);
        $this->finish($this->r, $old, Report::make()->at('aa')->cve('CVE-2026-0001')->cve('CVE-2026-0003', override: ['severity' => 'low']));
        // La suivante commence après la fin de la première, mais son résultat est enregistré avant.
        $new = $this->begin($this->r);
        $this->finish($this->r, $new, Report::make()->at('bb')->cve('CVE-2026-0003', override: ['severity' => 'critical']));
        $this->ingest($this->a, $new['job_id']);
        $this->ingest($this->a, $old['job_id']);
        self::assertSame(['CVE-2026-0001' => 'resolved/absent', 'CVE-2026-0003' => 'open/present'], $this->states());
        self::assertSame('critical', World::root()->selectOne("SELECT severity FROM findings WHERE rule_id = 'CVE-2026-0003'")->severity);
        self::assertSame(4, $this->rows('finding_observations'), 'les preuves tardives restent dans l\'historique');
        $current = $this->actingAs($this->a->owner)->getJson($this->a->url("applications/{$this->a->applicationId}/resources"))->json('data.0.assessment.scan_id');
        self::assertSame($new['scan'], $current);
    }

    public function test_overlapping_scans_keep_the_risk_open(): void
    {
        $this->scan($this->r, Report::make()->cve('CVE-2026-0001'));
        $first = $this->begin($this->r);
        $second = $this->begin($this->r);
        $this->finish($this->r, $first, Report::make()->at('bb')->cve('CVE-2026-0001'));
        $this->finish($this->r, $second, Report::make()->at('cc'));
        $this->ingest($this->a, $first['job_id']);
        $this->ingest($this->a, $second['job_id']);
        self::assertSame(['CVE-2026-0001' => 'open/unknown:order_ambiguous'], $this->states());
    }

    public function test_overlapping_scans_reopen_whatever_the_order_of_reception(): void
    {
        $this->scan($this->r, Report::make()->cve('CVE-2026-0001'));
        $first = $this->begin($this->r);
        $second = $this->begin($this->r);
        $this->finish($this->r, $first, Report::make()->at('bb')->cve('CVE-2026-0001'));
        $this->finish($this->r, $second, Report::make()->at('cc'));
        $this->ingest($this->a, $second['job_id']);
        $this->ingest($this->a, $first['job_id']);
        self::assertSame(['CVE-2026-0001' => 'open/present'], $this->states());
    }

    // ------------------------------------------------------------------ résultats refusés

    /** @return iterable<string, array{\Closure(Report): mixed, string}> */
    public static function rejected(): iterable
    {
        yield 'constats d\'un scanner en erreur' => [fn (Report $r) => $r->scanner('trivy', ['status' => 'error'])->cve('CVE-2026-0009'), 'COVERAGE_INCONSISTENT'];
        yield 'outil annoncé abouti et non abouti' => [fn (Report $r) => $r->warn('gitleaks_not_completed'), 'COVERAGE_INCONSISTENT'];
        yield 'scanner déclaré deux fois' => [fn (Report $r) => $r->scanners['bis'] = $r->scanners['trivy'], 'COVERAGE_INCONSISTENT'];
        yield 'inventaire complet sans SBOM' => [fn (Report $r) => $r->sbom = null, 'COVERAGE_INCONSISTENT'];
        yield 'base datée du futur' => [fn (Report $r) => $r->scanner('trivy', ['knowledge' => ['updated_at' => gmdate('Y-m-d\TH:i:s\Z', time() + 90000)] + $r->scanners['trivy']['knowledge']]), 'KNOWLEDGE_DATE_INVALID'];
        yield 'SBOM d\'un autre format' => [fn (Report $r) => $r->sbom = '{"spdxVersion":"SPDX-2.3"}', 'SBOM_INVALID'];
        yield 'valeur de secret ajoutée' => [fn (Report $r) => $r->findings[] = ['kind' => 'finding', 'class' => 'secret', 'rule_id' => 'r', 'severity' => 'unknown', 'location' => 'x', 'match' => 'SYNTHETIC'], 'INVENTORY_INVALID'];
        yield 'caractère nul' => [fn (Report $r) => $r->library("a\0b"), 'INVENTORY_INVALID'];
    }

    #[DataProvider('rejected')]
    public function test_inconsistent_result_is_rejected_as_a_whole(\Closure $change, string $code): void
    {
        $change($report = Report::make()->library('lodash')->secret());
        $scan = $this->scan($this->r, $report);
        self::assertSame(['rejected', null, $code], [$scan->status, $scan->completeness, $scan->error_code]);
        self::assertSame([0, 0, 0, 0], [$this->rows('snapshots'), $this->rows('components'), $this->rows('findings'), $this->rows('scan_runs')]);
        $application = $this->actingAs($this->a->owner)->getJson($this->a->url("applications/{$this->a->applicationId}"))->json('data.source');
        self::assertSame(['error', true], [$application['state'], $application['last_scan_failed']]);
    }

    public function test_counts_and_stored_content_are_verified(): void
    {
        $lease = $this->begin($this->r);
        $report = Report::make()->library('lodash');
        $inventory = $this->send($lease, 'inventory.ndjson', $report->inventory());
        $sbom = $this->send($lease, 'sbom.cdx.json', Report::SBOM);
        $result = $report->result($inventory, $sbom, 'refs/heads/main');
        $result['counts']['findings'] = 4;
        $this->attempt($this->r, $lease, 'complete', ['result' => $result, 'artifact_ids' => [$inventory, $sbom]]);
        $this->ingest($this->a);
        self::assertSame('INVENTORY_COUNT_MISMATCH', World::root()->selectOne('SELECT error_code FROM scans')->error_code);

        // Fichier altéré dans le stockage après réception.
        $lease = $this->begin($this->r);
        $this->finish($this->r, $lease, $report->secret());
        $key = World::root()->selectOne("SELECT object_key FROM artifacts WHERE job_attempt_id = ? AND artifact_key = 'inventory.ndjson'", [$lease['attempt_id']])->object_key;
        $file = config('guardian.storage_path').'/'.$key;
        file_put_contents($file, str_replace('config.js', 'autre0.js', file_get_contents($file)));
        $this->ingest($this->a);
        self::assertSame('ARTIFACT_CORRUPTED', World::root()->selectOne('SELECT error_code FROM scans WHERE id = ?', [$lease['scan']])->error_code);
    }

    public function test_artifacts_of_another_mission_are_refused(): void
    {
        $other = $this->begin($this->r);
        $foreign = $this->send($other, 'inventory.ndjson', Report::make()->inventory());
        $lease = $this->begin($this->r);
        $sbom = $this->send($lease, 'sbom.cdx.json', Report::SBOM);
        $result = Report::make()->result($foreign, $sbom, 'refs/heads/main');
        $this->attempt($this->r, $lease, 'complete', ['result' => $result, 'artifact_ids' => [$foreign, $sbom]], 422)->assertJsonPath('code', 'ARTIFACT_INVALID');
        // Désigné dans le résultat sans être déclaré : accepté par le protocole, refusé à l'enregistrement.
        $this->attempt($this->r, $lease, 'complete', ['result' => $result, 'artifact_ids' => [$sbom]]);
        $this->ingest($this->a);
        self::assertSame('ARTIFACT_MISSING', World::root()->selectOne('SELECT error_code FROM scans WHERE id = ?', [$lease['scan']])->error_code);
    }

    // ------------------------------------------------------------------ pannes

    public function test_ingestion_is_atomic_retried_then_abandoned_visibly(): void
    {
        $lease = $this->begin($this->r);
        $report = Report::make();
        foreach (range(1, 1200) as $i) {
            $report->library("lib-{$i}");
        }
        $this->finish($this->r, $lease, $report->secret());
        // Panne au milieu du second passage : rien ne subsiste des lots déjà écrits.
        World::root()->statement('ALTER TABLE findings ADD CONSTRAINT panne CHECK (false) NOT VALID');
        try {
            $this->ingest($this->a);
            self::assertSame(['pending', 1], array_values((array) World::root()->selectOne('SELECT status, ingestion_failures FROM scans')));
            self::assertSame([0, 0, 0, 1], [$this->rows('components'), $this->rows('snapshots'), $this->rows('scan_runs'), $this->rows('outbox_events WHERE published_at IS NULL')]);
            World::root()->update('UPDATE scans SET ingestion_failures = 9');
            $this->ingest($this->a);
            self::assertSame(['failed', 'INGESTION_FAILED'], array_values((array) World::root()->selectOne('SELECT status, error_code FROM scans')));
            $this->ingest($this->a);
            self::assertSame(0, $this->rows('outbox_events WHERE published_at IS NULL'), 'l\'événement ne boucle pas');
        } finally {
            World::root()->statement('ALTER TABLE findings DROP CONSTRAINT panne');
        }
    }

    public function test_transient_failure_is_recovered(): void
    {
        $lease = $this->begin($this->r);
        $this->finish($this->r, $lease, Report::make()->library('lodash'));
        $real = app(ArtifactStorage::class);
        $this->app->instance(ArtifactStorage::class, $this->createStub(ArtifactStorage::class));
        $this->ingest($this->a);
        self::assertSame('pending', World::root()->selectOne('SELECT status FROM scans')->status);
        $this->app->instance(ArtifactStorage::class, $real);
        $this->ingest($this->a);
        self::assertSame('ingested', World::root()->selectOne('SELECT status FROM scans')->status);
    }

    public function test_failed_and_cancelled_missions_leave_an_explicit_state(): void
    {
        $lease = $this->begin($this->r);
        $this->attempt($this->r, $lease, 'fail', ['error_code' => 'AUTH_INVALID', 'retryable' => false]);
        $this->ingest($this->a);
        self::assertSame(['aborted', 'AUTH_INVALID'], array_values((array) World::root()->selectOne('SELECT status, error_code FROM scans')));
        $this->actingAs($this->a->owner);
        self::assertSame(['error', true], array_values(array_intersect_key($this->getJson($this->a->url("applications/{$this->a->applicationId}"))->json('data.source'), ['state' => 0, 'last_scan_failed' => 0])));

        // Annulée avant tout départ : aucun agent ne l'aurait signalé.
        $scan = $this->postJson($this->a->url("applications/{$this->a->applicationId}/scans"), ['resource_id' => $this->r->resourceId])->assertStatus(202)->json('data');
        $this->postJson($this->a->url("jobs/{$scan['job_id']}/cancel"), ['reason' => 'SYNTHETIC'])->assertOk();
        $this->ingest($this->a);
        self::assertSame(['aborted', 'CANCELLED'], array_values((array) World::root()->selectOne('SELECT status, error_code FROM scans WHERE id = ?', [$scan['id']])));
    }

    public function test_stale_knowledge_is_shown_even_when_the_scan_was_complete(): void
    {
        $this->scan($this->r, Report::make());
        World::root()->update("UPDATE scan_runs SET knowledge_at = knowledge_at - interval '8 days'");
        $this->actingAs($this->a->owner);
        self::assertSame('stale', $this->getJson($this->a->url("applications/{$this->a->applicationId}"))->json('data.source.state'));
        $overview = $this->getJson($this->a->url('overview'))->assertOk()->json('data');
        self::assertSame([['stale' => 1], 'not_evaluated'], [$overview['sources'], $overview['compliance']]);
    }

    // ------------------------------------------------------------------ isolation

    public function test_identical_repositories_of_two_organizations_never_mix(): void
    {
        $b = $this->world->tenant('beta');
        $rb = $this->repository($b);
        $report = fn () => Report::make()->library('lodash')->cve('CVE-2026-0001')->secret();
        $this->scan($this->r, $report());
        $this->scan($rb, $report());
        $this->scan($rb, Report::make()->at('bb'));
        $status = fn (Tenant $t) => array_column(World::root()->select('SELECT DISTINCT status FROM findings WHERE organization_id = ?', [$t->id]), 'status');
        self::assertSame([['open'], ['resolved']], [$status($this->a), $status($b)]);
        self::assertSame(2, $this->rows('components'));
        // Identifiants de B dans les filtres et corps de A.
        $this->actingAs($this->a->owner);
        $foreign = World::root()->selectOne('SELECT snapshot_id FROM scans WHERE organization_id = ? LIMIT 1', [$b->id])->snapshot_id;
        $this->getJson($this->a->url("applications/{$this->a->applicationId}/components?snapshot_id={$foreign}"))->assertStatus(404);
        $this->getJson($this->a->url("findings?application_id={$b->applicationId}"))->assertOk()->assertJsonCount(0, 'data');
        $this->postJson($this->a->url("applications/{$this->a->applicationId}/scans"), ['resource_id' => $rb->resourceId])->assertStatus(422);
        $this->postJson($this->a->url("applications/{$this->a->applicationId}/resources"), ['connection_id' => $rb->connectionId, 'project_key' => '42'])->assertStatus(422);
        $this->postJson($this->a->url('connections'), ['name' => 'x', 'pool_id' => $b->poolId, 'type' => 'gitlab', 'base_url' => 'https://gitlab.synthetic.test'])->assertStatus(422);
    }
}
