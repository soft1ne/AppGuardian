<?php

declare(strict_types=1);

namespace Tests\Feature;

use Tests\Support\Report;
use Tests\Support\RunsScans;
use Tests\Support\World;
use Tests\TestCase;

/** Résultat volumineux : mémoire bornée et durée compatible avec le délai d'Horizon (300 s). */
final class LargeInventoryTest extends TestCase
{
    use RunsScans;

    public function test_a_large_result_is_streamed_recorded_then_resolved(): void
    {
        $t = $this->world->tenant('alpha');
        $r = $this->repository($t);
        $lease = $this->begin($r);
        $n = 20_000;
        $report = Report::make();
        foreach (range(1, $n) as $i) {
            $report->library("bibliotheque-synthetique-{$i}")->cve('CVE-2026-'.(10_000 + $i % 3000), "bibliotheque-synthetique-{$i}");
        }
        $this->finish($r, $lease, $report);
        unset($report);
        gc_collect_cycles();
        memory_reset_peak_usage();
        $before = memory_get_usage();
        $start = hrtime(true);
        $this->ingest($t);
        $seconds = (hrtime(true) - $start) / 1e9;
        $peak = (memory_get_peak_usage() - $before) / 1048576;
        fwrite(STDERR, sprintf("\n[mesure] %d composants et %d constats : %.1f s, +%.1f Mio\n", $n, $n, $seconds, $peak));
        $counts = World::root()->selectOne("SELECT (SELECT count(*) FROM snapshot_components) AS c, (SELECT count(*) FROM findings WHERE status = 'open') AS f, (SELECT count(*) FROM vulnerabilities) AS v");
        self::assertSame([$n, $n, 3000], array_map(intval(...), array_values((array) $counts)));
        self::assertLessThan(32, $peak, 'la mémoire ne dépend pas du nombre de lignes');
        self::assertLessThan(40, $seconds, 'une durée quadratique dépasserait largement cette marge');

        // Pagination stable de bout en bout sur des lignes créées dans la même transaction.
        $this->actingAs($t->owner);
        $seen = [];
        $cursor = '';
        for ($page = 0; $page < 5; $page++) {
            $data = $this->getJson($t->url("applications/{$t->applicationId}/components?limit=100{$cursor}"))->assertOk()->json();
            array_push($seen, ...array_column($data['data'], 'id'));
            $cursor = '&cursor='.$data['meta']['next_cursor'];
        }
        self::assertCount(500, array_unique($seen));

        $this->scan($r, Report::make()->at('bb'));
        self::assertSame($n, (int) World::root()->selectOne("SELECT count(*) AS n FROM findings WHERE status = 'resolved'")->n);
    }
}
