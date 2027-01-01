<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Agents\Enrollment;
use App\Domain\Jobs\ArtifactIntake;
use App\Domain\Jobs\LeaseProof;
use App\Domain\Storage\StorageQuota;
use Illuminate\Support\Facades\Artisan;
use Tests\Support\Race;
use Tests\Support\Report;
use Tests\Support\Repository;
use Tests\Support\RunsScans;
use Tests\Support\Tenant;
use Tests\Support\World;
use Tests\TestCase;

/** Quotas, conservation et purge des artefacts. */
final class StorageTest extends TestCase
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

    private function quota(Tenant $t, int $bytes): void
    {
        $this->world->in($t->id, fn () => app(StorageQuota::class)->setLimit($bytes));
    }

    private function used(Tenant $t): int
    {
        return (int) (World::root()->selectOne('SELECT used_bytes FROM organization_storage WHERE organization_id = ?', [$t->id])->used_bytes ?? 0);
    }

    /** Invariant : le compteur est exactement la somme des objets non supprimés. */
    private function assertExact(Tenant $t): void
    {
        self::assertSame((int) World::root()->selectOne("SELECT COALESCE(sum(size_bytes), 0) AS n FROM artifacts WHERE organization_id = ? AND state <> 'expired'", [$t->id])->n, $this->used($t));
    }

    /** @return list<string> */
    private function files(): array
    {
        return glob(config('guardian.storage_path').'/org/*/jobs/*/attempts/*/*') ?: [];
    }

    public function test_quota_is_exact_under_concurrency(): void
    {
        $lease = $this->begin($this->r);
        $this->quota($this->a, 350_000);
        $put = function (string $key) use ($lease): string {
            $proof = new LeaseProof(app(Enrollment::class)->authenticate($lease['agent']['token']), $lease['job_id'], $lease['attempt_id'], $lease['generation'], $lease['lease_token']);
            $content = str_repeat('a', 100_000);
            fwrite($stream = fopen('php://temp', 'r+'), $content);
            rewind($stream);

            return app(ArtifactIntake::class)->store($proof, $key, hash('sha256', $content), 100_000, $stream)['artifact_id'];
        };
        $results = Race::run(8, fn (int $i): string => $put("part-{$i}"));
        $refused = array_filter($results, fn (string $r) => $r === 'error:STORAGE_QUOTA_EXCEEDED');
        self::assertCount(5, $refused, json_encode($results));
        self::assertSame(300_000, $this->used($this->a));
        self::assertCount(3, $this->files());
        $this->assertExact($this->a);

        // Libération et réservation simultanées : la purge rend la place sans fausser le compteur.
        $this->attempt($this->r, $lease, 'fail', ['error_code' => 'INVALID_INPUT', 'retryable' => false]);
        $lease = $this->begin($this->r);
        Race::run(6, fn (int $i): mixed => $i < 2 ? app(ArtifactIntake::class)->purge() : rescue(fn () => $put("suite-{$i}"), 'refusé', false));
        app(ArtifactIntake::class)->purge();
        self::assertLessThanOrEqual(350_000, $this->used($this->a));
        $this->assertExact($this->a);
    }

    public function test_quota_of_one_organization_does_not_affect_another(): void
    {
        $b = $this->world->tenant('beta');
        $rb = $this->repository($b);
        $this->quota($this->a, 10);
        $lease = $this->begin($this->r);
        $this->send($lease, 'inventory.ndjson', Report::make()->inventory(), 409);
        $this->attempt($this->r, $lease, 'fail', ['error_code' => 'STORAGE_QUOTA_EXCEEDED', 'retryable' => true]);
        $this->ingest($this->a);
        // Refus définitif et visible : réessayer ne libère pas de place.
        self::assertSame(['aborted', 'STORAGE_QUOTA_EXCEEDED'], array_values((array) World::root()->selectOne('SELECT status, error_code FROM scans')));
        self::assertSame('ingested', $this->scan($rb, Report::make())->status);
        self::assertSame(0, Artisan::call('guardian:storage-quota', ['organization' => $this->a->id, 'mebibytes' => '100']));
        self::assertSame('ingested', $this->scan($this->r, Report::make())->status);
        self::assertSame(1, Artisan::call('guardian:storage-quota', ['organization' => 'x']));
    }

    public function test_evidence_expires_by_kind_and_releases_space(): void
    {
        $this->scan($this->r, Report::make()->library('lodash'));
        $kept = fn (string $kind) => (int) World::root()->selectOne('SELECT round(extract(epoch FROM expires_at - clock_timestamp()) / 86400) AS d FROM artifacts WHERE kind = ?', [$kind])->d;
        self::assertSame([30, 365], [$kept('inventory'), $kept('sbom')]);
        self::assertSame(0, app(ArtifactIntake::class)->purge());
        World::root()->update("UPDATE artifacts SET expires_at = clock_timestamp() WHERE kind = 'inventory'");
        self::assertSame(1, app(ArtifactIntake::class)->purge());
        self::assertCount(1, $this->files());
        self::assertSame(strlen(Report::SBOM), $this->used($this->a));
        $this->assertExact($this->a);
        // L'inventaire normalisé reste consultable ; le fichier brut est annoncé indisponible.
        $scan = World::root()->selectOne('SELECT id FROM scans')->id;
        $detail = $this->actingAs($this->a->owner)->getJson($this->a->url("scans/{$scan}"))->assertOk()->json('data');
        self::assertSame([false, true], array_column($detail['artifacts'], 'available'));
        $this->getJson($this->a->url("artifacts/{$detail['artifacts'][0]['id']}/download"))->assertStatus(404);
        $this->getJson($this->a->url("applications/{$this->a->applicationId}/components"))->assertOk()->assertJsonCount(1, 'data');
    }

    public function test_orphan_files_are_swept_and_known_ones_kept(): void
    {
        $this->scan($this->r, Report::make());
        $known = $this->files();
        $orphan = dirname($known[0]).'/'.str_repeat('ab', 16);
        file_put_contents($orphan, 'SYNTHETIC');
        self::assertSame(0, app(ArtifactIntake::class)->sweepOrphans(), 'un fichier récent peut être en cours de réception');
        foreach ([$orphan, ...$known] as $file) {
            touch($file, time() - 3 * 86400);
        }
        self::assertSame(1, app(ArtifactIntake::class)->sweepOrphans());
        self::assertSame($known, $this->files());
    }

    public function test_altered_evidence_is_never_served(): void
    {
        $this->scan($this->r, Report::make());
        $artifact = World::root()->selectOne("SELECT id, object_key FROM artifacts WHERE kind = 'sbom'");
        file_put_contents(config('guardian.storage_path').'/'.$artifact->object_key, str_replace('1.6', '1.5', Report::SBOM));
        $this->actingAs($this->a->owner)->getJson($this->a->url("artifacts/{$artifact->id}/download"))->assertStatus(503)->assertJsonPath('code', 'ARTIFACT_CORRUPTED');
    }

    /** @return list<object> */
    private function evidence(): array
    {
        return World::root()->select("SELECT a.id, a.kind, a.state, round(extract(epoch FROM a.expires_at - a.created_at) / 86400)::int AS days FROM artifacts a JOIN job_attempts t ON t.id = a.job_attempt_id WHERE a.kind IN ('inventory', 'sbom') ORDER BY t.started_at, a.kind");
    }

    public function test_retention_is_configurable_within_bounds_and_applies_to_existing_evidence(): void
    {
        $other = $this->world->tenant('beta');
        $theirs = $this->repository($other);
        $this->scan($theirs, Report::make());
        $this->scan($this->r, Report::make());
        $set = fn (array $options) => $this->artisan('guardian:retention', ['organization' => $this->a->id] + $options);
        foreach ([['--reports' => '6'], ['--reports' => '366'], ['--evidence' => '89'], ['--evidence' => '3651'], ['--reports' => '200', '--evidence' => '100'], ['--reports' => '-30'], ['--evidence' => 'toujours']] as $bad) {
            $set($bad)->assertFailed();
        }
        self::assertSame([30, 365, 30, 365], array_column($this->evidence(), 'days'));
        $set(['--reports' => '60', '--evidence' => '730'])->assertSuccessful();
        self::assertEqualsCanonicalizing([30, 365, 60, 730], array_column($this->evidence(), 'days'));
        $this->scan($this->r, Report::make());
        self::assertSame(2, count(array_filter($this->evidence(), fn (object $e) => $e->days === 730)));
        self::assertSame(1, (int) World::root()->selectOne("SELECT count(*) AS n FROM audit_logs WHERE action = 'organization.retention_set' AND organization_id = ?", [$this->a->id])->n);
    }

    /** ADR-032 : la SBOM courante d'un dépôt suivi survit à son échéance ; remplacée ou archivée, elle est purgée. */
    public function test_the_current_sbom_outlives_its_deadline_until_replaced_or_archived(): void
    {
        $expire = fn () => World::root()->update("UPDATE artifacts SET created_at = created_at - interval '400 days', expires_at = expires_at - interval '400 days' WHERE state = 'ready'");
        $states = fn (): array => array_map(fn (object $e) => "{$e->kind}:{$e->state}", $this->evidence());
        $this->scan($this->r, Report::make());
        $expire();
        app(ArtifactIntake::class)->purge();
        self::assertSame(['inventory:expired', 'sbom:ready'], $states());
        $this->assertExact($this->a);

        $this->scan($this->r, Report::make());
        app(ArtifactIntake::class)->purge();
        self::assertSame(['inventory:expired', 'sbom:expired', 'inventory:ready', 'sbom:ready'], $states());

        $expire();
        World::root()->update('UPDATE applications SET archived_at = clock_timestamp() WHERE organization_id = ?', [$this->a->id]);
        app(ArtifactIntake::class)->purge();
        self::assertSame(array_fill(0, 2, ['inventory:expired', 'sbom:expired']), array_chunk($states(), 2));
        $this->assertExact($this->a);
        self::assertSame([], $this->files());
    }
}
