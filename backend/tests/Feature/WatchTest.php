<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Maintenance\Refresh;
use App\Domain\Notifications\MailDispatcher;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use App\Domain\Watch\Watcher;
use Symfony\Component\Mime\Email;
use Tests\Support\Report;
use Tests\Support\RunsEvaluations;
use Tests\Support\SbomReport;
use Tests\Support\Tenant;
use Tests\Support\World;
use Tests\TestCase;

/** AC-M04 : la veille agit sans commit ni clic, sans doublon, et signale son propre arrêt. */
final class WatchTest extends TestCase
{
    use RunsEvaluations;

    private Tenant $t;

    protected function setUp(): void
    {
        parent::setUp();
        $this->t = $this->world->tenant('alpha');
    }

    private function watch(): int
    {
        app()->forgetScopedInstances();

        return app(Watcher::class)->run();
    }

    /** @return list<array<string, mixed>> */
    private function alerts(string $query = ''): array
    {
        return $this->actingAs($this->t->owner)->getJson($this->t->url("notifications{$query}"))->assertOk()->json('data');
    }

    private static function rows(string $sql): int
    {
        return (int) World::root()->selectOne("SELECT count(*) AS n FROM {$sql}")->n;
    }

    public function test_repositories_are_scanned_daily_and_never_twice(): void
    {
        $r = $this->repository($this->t);
        $this->beatRepository($r->agent['token'], $r->connectionId);
        self::assertSame(1, $this->watch(), 'jamais analysé');
        self::assertSame(0, $this->watch(), 'analyse déjà en attente');
        World::root()->update("UPDATE scans SET status = 'aborted', error_code = 'TIMEOUT'");
        self::assertSame(0, $this->watch(), 'un échec n\'est pas relancé chaque minute');
        World::root()->update("UPDATE scans SET created_at = created_at - interval '25 hours'");
        self::assertSame(1, $this->watch());
        World::root()->update("UPDATE scans SET status = 'aborted', created_at = created_at - interval '25 hours'");
        World::root()->update("UPDATE agents SET last_seen_at = clock_timestamp() - interval '1 hour'");
        self::assertSame(0, $this->watch(), 'aucun agent : aucune mission ne s\'accumule');
        World::root()->update('UPDATE agents SET last_seen_at = clock_timestamp()');
        World::root()->update('UPDATE applications SET archived_at = clock_timestamp()');
        self::assertSame(0, $this->watch(), 'application archivée');
    }

    private function beatRepository(string $token, string $connectionId): void
    {
        $this->agentPost($token, 'heartbeat', ['version' => 'test', 'capabilities' => ['git.fetch.v1', 'trivy.fs.v1', 'syft.dir.v1', 'gitleaks.dir.v1', "connection.{$connectionId}"], 'capacity' => 1, 'active_attempts' => []]);
    }

    public function test_a_newer_base_reveals_a_cve_without_any_git_activity_and_alerts_once(): void
    {
        $this->environment($this->t);
        $token = $this->ciToken($this->t);
        $agent = $this->evaluator($this->t, gmdate('Y-m-d\TH:i:s\Z', time() - 7200));
        $this->importSbom($token, self::digest('v1'));
        $this->evaluate($this->t, $agent, new SbomReport(self::digest('v1'), gmdate('Y-m-d\TH:i:s\Z', time() - 7200)));
        $this->attest($token, 'prod', [['component' => 'api', 'image' => 'registre.synthetic.test/api', 'digest' => self::digest('v1')]]);
        $this->refresh($this->t);
        self::assertSame([], $this->alerts());
        self::assertSame(0, $this->watch(), 'même base : rien à refaire');

        $newer = gmdate('Y-m-d\TH:i:s\Z', time() - 60);
        $this->beat($agent['token'], $newer, 'synthetic-db-2');
        self::assertSame(1, $this->watch());
        self::assertSame(0, $this->watch(), 'un seul recalcul par base');
        $this->evaluate($this->t, $agent, (new SbomReport(self::digest('v1'), $newer))->cve('CVE-2027-0001'));
        self::assertSame(0, $this->watch());
        $alerts = $this->alerts();
        self::assertSame([['vulnerability', 'CVE-2027-0001', 'critical', 'open']], array_map(fn (array $a) => [$a['kind'], $a['subject'], $a['severity'], $a['status']], $alerts));
        self::assertTrue($alerts[0]['data']['production']);

        // Trois bases plus tard, la même faille n'a toujours produit qu'une alerte.
        foreach ([50, 40, 30] as $age) {
            $date = gmdate('Y-m-d\TH:i:s\Z', time() - $age);
            $this->beat($agent['token'], $date);
            self::assertSame(1, $this->watch());
            $this->evaluate($this->t, $agent, (new SbomReport(self::digest('v1'), $date))->cve('CVE-2027-0001'));
        }
        self::assertCount(1, $this->alerts());

        // Prise en compte, l'alerte reste ouverte ; elle se ferme quand la faille disparaît, et une nouvelle s'ouvre si elle revient.
        $this->postJson($this->t->url("notifications/{$alerts[0]['id']}/acknowledge"))->assertOk()->assertJsonPath('data.status', 'open');
        self::assertSame([], $this->alerts('?pending=true'));
        foreach ([[20, false], [10, true]] as [$age, $present]) {
            $date = gmdate('Y-m-d\TH:i:s\Z', time() - $age);
            $this->beat($agent['token'], $date);
            $this->watch();
            $report = new SbomReport(self::digest('v1'), $date);
            $this->evaluate($this->t, $agent, $present ? $report->cve('CVE-2027-0001') : $report);
            self::assertSame($present ? ['open', 'closed'] : ['closed'], array_column($this->alerts(), 'status'));
        }
    }

    public function test_a_recalculation_opens_a_finding_in_code_but_never_resolves_one(): void
    {
        $r = $this->repository($this->t);
        $old = gmdate('Y-m-d\TH:i:s\Z', time() - 7200);
        $this->scan($r, (new Report($old))->library('lodash')->cve('CVE-2026-0001'));
        $agent = $this->evaluator($this->t, $newer = gmdate('Y-m-d\TH:i:s\Z', time() - 60));
        self::assertSame(1, $this->watch());
        // La base récente ne connaît plus la première faille et en révèle une autre. Nom et version identiques au dépôt.
        $report = (new SbomReport(null, $newer))->cve('CVE-2027-0002', 'lodash', 'high', 'npm', '1.0.0', ['1.0.3']);
        $report->document = ['subject' => ['name' => null, 'digest' => null, 'commit' => null], 'system' => null] + $report->document;
        $report->ecosystems = ['npm' => ['ecosystem' => 'npm', 'packages' => 1, 'not_evaluated' => 0, 'reasons' => []]];
        $this->evaluate($this->t, $agent, $report);
        $findings = $this->actingAs($this->t->owner)->getJson($this->t->url('findings'))->json('data');
        $states = array_column(array_map(fn (array $f) => [$f['rule_id'], [$f['status'], $f['location']]], $findings), 1, 0);
        ksort($states);
        self::assertSame(['CVE-2026-0001' => ['open', 'package-lock.json'], 'CVE-2027-0002' => ['open', 'package-lock.json']], $states);
        $id = array_find($findings, fn (array $f) => $f['rule_id'] === 'CVE-2027-0002')['id'];
        $this->getJson($this->t->url("findings/{$id}/observations"))->assertJsonPath('data.0.origin', 'recalculation')->assertJsonPath('data.0.scan_id', null);

        // L'analyse suivante du dépôt retrouve la même faille : un seul constat.
        $this->scan($r, (new Report($newer))->library('lodash')->cve('CVE-2027-0002', override: ['fixed_versions' => ['1.0.3']]));
        self::assertSame(2, self::rows('findings'));
        self::assertSame('resolved', World::root()->selectOne("SELECT status FROM findings WHERE rule_id = 'CVE-2026-0001'")->status);
    }

    public function test_a_first_evaluation_gives_one_summary(): void
    {
        $report = Report::make()->library('lodash');
        foreach (range(1, 12) as $i) {
            $report->cve(sprintf('CVE-2026-%04d', $i));
        }
        $this->scan($this->repository($this->t), $report);
        $this->refresh($this->t);
        $alerts = $this->alerts();
        self::assertSame(['vulnerability_summary'], array_column($alerts, 'kind'));
        self::assertSame([12, true], [$alerts[0]['data']['count'], $alerts[0]['data']['first']]);
        $this->refresh($this->t);
        self::assertCount(1, $this->alerts());
    }

    public function test_a_stopped_watch_is_an_alert(): void
    {
        $this->scan($this->repository($this->t), Report::make()->library('lodash'));
        $this->refresh($this->t);
        self::assertSame([], $this->alerts());
        World::root()->update("UPDATE scans SET started_at = started_at - interval '40 days', finished_at = finished_at - interval '40 days'");
        World::root()->update("UPDATE scan_runs SET knowledge_at = knowledge_at - interval '40 days' WHERE knowledge_at IS NOT NULL");
        World::root()->update("UPDATE evaluations SET knowledge_at = knowledge_at - interval '40 days'");
        World::root()->update("UPDATE application_watch SET planned_at = clock_timestamp() - interval '25 hours'");
        app()->forgetScopedInstances();
        self::assertSame(1, app(Refresh::class)->due(), 'le passage du temps suffit');
        self::assertSame(['watch'], array_column($this->alerts(), 'kind'));
        self::assertNotNull(self::actionNamed($this->plan($this->t), 'restore_watch'));
    }

    public function test_watch_status_explains_why_nothing_can_be_recalculated(): void
    {
        $state = fn (): array => $this->actingAs($this->t->owner)->getJson($this->t->url('watch'))->assertOk()->json('data.pools.0');
        self::assertSame(['no_agent', true], [$state()['recalculation'], $state()['stale']]);
        $this->world->agent($this->t);
        World::root()->update('UPDATE agents SET last_seen_at = clock_timestamp()');
        self::assertSame('unsupported', $state()['recalculation']);
        $this->evaluator($this->t);
        self::assertSame(['ready', false], [$state()['recalculation'], $state()['stale']]);
        $this->patchJson($this->t->url("pools/{$this->t->poolId}"), ['allowed_job_types' => ['repository.scan']])->assertOk();
        self::assertSame('not_allowed', $state()['recalculation']);
        $this->patchJson($this->t->url("pools/{$this->t->poolId}"), ['allowed_job_types' => ['shell.exec']])->assertStatus(422);
    }

    /** @param list<Email> $sent */
    private function mail(array &$sent, bool $fail = false): int
    {
        app()->forgetScopedInstances();

        return (new MailDispatcher(app(TenantContext::class), app(TenantDirectory::class), function (Email $e) use (&$sent, $fail): void {
            $fail ? throw new \RuntimeException('SYNTHETIC smtp') : $sent[] = $e;
        }, 'AppGuardian <guardian@synthetic.test>', 'https://guardian.synthetic.test'))->run();
    }

    public function test_mail_goes_once_to_members_who_asked_and_carries_no_evidence(): void
    {
        $this->actingAs($this->t->owner)->putJson($this->t->url('notification-preference'), ['email_enabled' => true, 'minimum_severity' => 'high'])->assertOk()->assertJsonPath('data.email_available', false);
        $this->scan($this->repository($this->t), Report::make()->library('lodash')->cve('CVE-2026-0001', override: ['title' => "SYNTHETIC\r\nBcc: pirate@example.test"])->secret());
        $this->refresh($this->t);
        $sent = [];
        $this->mail($sent, fail: true);
        self::assertSame(['pending', 1], array_values((array) World::root()->selectOne('SELECT status, attempts FROM notification_deliveries')));
        World::root()->update('UPDATE notification_deliveries SET available_at = clock_timestamp()');
        $this->mail($sent);
        $this->mail($sent);
        self::assertCount(1, $sent);
        self::assertSame('owner@alpha.example', $sent[0]->getTo()[0]->getAddress());
        $raw = $sent[0]->toString();
        self::assertStringNotContainsString('pirate', $raw);
        self::assertStringNotContainsString('src/config.js', $raw);
        self::assertStringContainsString('Message-ID: <', $raw);
        self::assertSame(0, self::rows("notification_deliveries WHERE status <> 'sent'"));
    }

    public function test_mail_is_silent_without_consent_below_threshold_or_for_a_disabled_account(): void
    {
        $r = $this->repository($this->t);
        $this->scan($r, Report::make()->library('lodash')->cve('CVE-2026-0001'));
        $this->refresh($this->t);
        self::assertSame(0, self::rows('notification_deliveries'), 'aucun envoi sans demande');
        $this->actingAs($this->t->owner)->putJson($this->t->url('notification-preference'), ['email_enabled' => true, 'minimum_severity' => 'critical'])->assertOk();
        $this->scan($r, Report::make()->at('b')->library('lodash')->cve('CVE-2026-0001')->cve('CVE-2026-0002'));
        $this->refresh($this->t);
        self::assertSame(0, self::rows('notification_deliveries'), 'sous le seuil choisi');
        $this->scan($r, Report::make()->at('c')->library('lodash')->cve('CVE-2026-0001')->cve('CVE-2026-0002')->cve('CVE-2026-0003', override: ['severity' => 'critical']));
        $this->refresh($this->t);
        World::root()->update("UPDATE users SET status = 'disabled'");
        $sent = [];
        $this->mail($sent);
        self::assertSame([], $sent);
        self::assertSame(1, self::rows("notification_deliveries WHERE status = 'failed'"));
    }
}
