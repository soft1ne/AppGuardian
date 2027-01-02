<?php

declare(strict_types=1);

namespace App\Domain\Maintenance;

use App\Domain\Deployment\InService;
use App\Domain\Evaluation\SnapshotStates;
use App\Domain\Inventory\Assessments;
use Illuminate\Support\Facades\DB;

/**
 * Tout ce que le plan peut lire, en un seul endroit : il ne déduit rien d'autre.
 *
 * @phpstan-import-type Assessment from Assessments
 * @phpstan-import-type State from SnapshotStates
 * @phpstan-import-type Place from InService
 *
 * @phpstan-type Source array{id: string, name: string, commit: ?string, snapshot_id: ?string, assessment: Assessment, evaluation: State}
 * @phpstan-type Gap array{code: string, place: ?string, detail: ?string}
 */
final class PlanInputs
{
    public function __construct(private readonly Assessments $assessments, private readonly SnapshotStates $states) {}

    /** @return list<Source> dépôts suivis et leur dernière analyse */
    public function sources(string $applicationId): array
    {
        $assessments = $this->assessments->resources([$applicationId])[$applicationId];
        $rows = DB::select(
            "SELECT r.id, r.display_name, s.snapshot_id, n.immutable_ref FROM application_resources a JOIN resources r ON r.organization_id = a.organization_id AND r.id = a.resource_id
             LEFT JOIN LATERAL (SELECT snapshot_id FROM scans WHERE organization_id = a.organization_id AND application_id = a.application_id AND resource_id = r.id AND requested_ref = r.default_ref AND status = 'ingested' ORDER BY started_at DESC, id DESC LIMIT 1) s ON true
             LEFT JOIN snapshots n ON n.organization_id = a.organization_id AND n.id = s.snapshot_id WHERE a.application_id = ? ORDER BY r.display_name, r.id", [$applicationId]);
        $states = $this->states->of(array_values(array_filter(array_column($rows, 'snapshot_id'))));

        return array_map(fn (object $r) => [
            'id' => $r->id, 'name' => $r->display_name, 'commit' => $r->immutable_ref, 'snapshot_id' => $r->snapshot_id,
            'assessment' => $assessments[$r->id] ?? Assessments::NONE, 'evaluation' => $states[$r->snapshot_id] ?? SnapshotStates::MISSING,
        ], $rows);
    }

    /**
     * Ce qui n'a pas pu être évalué. Chaque entrée est affichée : une lacune n'est jamais silencieuse.
     *
     * @param  list<Source>  $sources
     * @param  array<string, Place>  $places
     * @return list<Gap>
     */
    public function gaps(string $applicationId, array $sources, array $places): array
    {
        $gaps = [];
        $add = function (string $code, ?string $place = null, ?string $detail = null) use (&$gaps): void {
            $gaps["{$code}|{$place}|{$detail}"] = ['code' => $code, 'place' => $place, 'detail' => $detail];
        };
        if ($sources === []) {
            $add('no_repository');
        }
        foreach ($sources as $s) {
            match ($s['assessment']['state']) {
                'not_evaluated' => $add('source_not_scanned', $s['name']),
                'error' => $add('source_scan_failed', $s['name']),
                'stale' => $add('source_stale', $s['name']),
                default => null,
            };
            if ($s['assessment']['last_scan_failed'] && $s['assessment']['state'] !== 'error') {
                $add('source_last_scan_failed', $s['name']);
            }
            $this->evaluation($add, $s['evaluation'], $s['name'], 'source');
        }
        if (! array_any($places, fn (array $p) => $p['kind'] === 'prod' && $p['state'] !== 'unknown')) {
            $add('production_unknown');
        }
        foreach ($places as $p) {
            if ($p['state'] === 'unknown' && $p['kind'] !== 'prod') {
                $add('environment_unknown', $p['slug']);
            }
            if ($p['state'] === 'divergent') {
                $add('versions_divergent', $p['slug']);
            }
            foreach ($p['services'] as $s) {
                $name = "{$p['slug']} / {$s['component']}";
                match ($s['evaluation']['state']) {
                    'missing' => $add('version_without_inventory', $name),
                    'pending' => $add('evaluation_pending', $name),
                    'error' => $add('evaluation_failed', $name),
                    'stale' => $add('evaluation_stale', $name),
                    default => null,
                };
                $this->evaluation($add, $s['evaluation'], $name, 'environment');
                if ($s['subject'] === 'commit') {
                    $add('build_not_observed', $name);
                }
            }
        }
        foreach (DB::select("SELECT label, version, reason FROM support_statuses WHERE application_id = ? AND state = 'unknown' ORDER BY label, version", [$applicationId]) as $s) {
            $add('support_unknown', "{$s->label} {$s->version}", $s->reason);
        }

        return array_values($gaps);
    }

    /**
     * @param  \Closure(string, ?string, ?string): void  $add
     * @param  State  $evaluation
     */
    private function evaluation(\Closure $add, array $evaluation, string $place, string $kind): void
    {
        foreach ($evaluation['limits'] as $limit) {
            $add("{$kind}_limited", $place, $limit);
        }
        foreach ($evaluation['ecosystems'] as $name => $e) {
            if ($e['state'] === 'partial' && $e['packages'] > 0) {
                foreach ($e['reasons'] as $reason) {
                    $add("{$kind}_limited", "{$place} ({$name})", $reason);
                }
            }
        }
    }
}
