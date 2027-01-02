<?php

declare(strict_types=1);

namespace App\Domain\Evaluation;

use App\Domain\Inventory\Coverage;
use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;

/**
 * Ce que l'on sait d'un instantané aujourd'hui : sa dernière évaluation exploitable, et si elle l'est encore.
 *
 * @phpstan-import-type Ecosystem from Qualification
 *
 * @phpstan-type State array{state: string, id: ?string, origin: ?string, scanner_version: ?string, bundle_id: ?string, knowledge_at: ?string, finished_at: ?string, ecosystems: array<string, Ecosystem>, limits: list<string>}
 */
final class SnapshotStates
{
    public const array MISSING = ['state' => 'missing', 'id' => null, 'origin' => null, 'scanner_version' => null, 'bundle_id' => null, 'knowledge_at' => null, 'finished_at' => null, 'ecosystems' => [], 'limits' => []];

    /**
     * @param  list<string>  $snapshotIds
     * @return array<string, State>
     */
    public function of(array $snapshotIds): array
    {
        $out = [];
        $stale = Coverage::staleBefore(CarbonImmutable::now());
        foreach (DB::select(
            "SELECT s.id AS snapshot_id, u.*, l.status AS last_status, l.completeness AS last_completeness, EXISTS (SELECT FROM evaluations p WHERE p.organization_id = s.organization_id AND p.snapshot_id = s.id AND p.status = 'pending') AS pending
             FROM snapshots s
             LEFT JOIN LATERAL (SELECT id, origin, completeness, scanner_version, bundle_id, knowledge_at, finished_at, ecosystems, limits FROM evaluations
                WHERE organization_id = s.organization_id AND snapshot_id = s.id AND status = 'ingested' AND completeness <> 'error' ORDER BY knowledge_at DESC NULLS LAST, started_at DESC LIMIT 1) u ON true
             LEFT JOIN LATERAL (SELECT status, completeness FROM evaluations WHERE organization_id = s.organization_id AND snapshot_id = s.id AND status <> 'pending' ORDER BY created_at DESC LIMIT 1) l ON true
             WHERE s.id = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)::uuid))",
            [json_encode(array_values(array_unique($snapshotIds)), JSON_THROW_ON_ERROR)],
        ) as $row) {
            $out[$row->snapshot_id] = $row->id === null
                ? ['state' => $row->pending || $row->last_status === null ? 'pending' : 'error'] + self::MISSING
                : [
                    'state' => $row->knowledge_at === null || CarbonImmutable::parse($row->knowledge_at)->lessThan($stale) ? 'stale' : $row->completeness,
                    'id' => $row->id, 'origin' => $row->origin, 'scanner_version' => $row->scanner_version, 'bundle_id' => $row->bundle_id, 'knowledge_at' => $row->knowledge_at, 'finished_at' => $row->finished_at,
                    'ecosystems' => json_decode($row->ecosystems, true), 'limits' => json_decode($row->limits, true),
                ];
        }

        return $out;
    }
}
