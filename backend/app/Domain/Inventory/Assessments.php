<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use App\Domain\Tenancy\TenantContext;
use Illuminate\Support\Facades\DB;

/**
 * État de la preuve de source, par dépôt puis par application. « complete » qualifie la couverture de l'analyse, jamais l'absence de risque.
 *
 * @phpstan-type Assessment array{state: string, scan_id: ?string, observed_at: ?string, knowledge_updated_at: ?string, last_scan_failed: bool}
 */
final class Assessments
{
    public const array NONE = ['state' => 'not_evaluated', 'scan_id' => null, 'observed_at' => null, 'knowledge_updated_at' => null, 'last_scan_failed' => false];

    public function __construct(private readonly TenantContext $context) {}

    /**
     * @param  list<string>  $applicationIds
     * @return array<string, array<string, Assessment>> application puis dépôt
     */
    public function resources(array $applicationIds): array
    {
        $out = array_fill_keys($applicationIds, []);
        $rows = DB::select(
            "SELECT a.application_id, a.resource_id, s.id AS scan_id, s.started_at, s.completeness, k.knowledge_at, COALESCE(l.status IN ('rejected', 'failed', 'aborted') AND l.error_code IS DISTINCT FROM 'CANCELLED', false) AS failed,
                COALESCE(s.started_at < clock_timestamp() - make_interval(days => ?), false) OR COALESCE(k.knowledge_at < clock_timestamp() - make_interval(days => ?), false) AS stale
             FROM application_resources a JOIN resources r ON r.organization_id = a.organization_id AND r.id = a.resource_id
             LEFT JOIN LATERAL (SELECT id, started_at, completeness FROM scans WHERE organization_id = a.organization_id AND application_id = a.application_id AND resource_id = a.resource_id
                AND requested_ref = r.default_ref AND status = 'ingested' ORDER BY started_at DESC, id DESC LIMIT 1) s ON true
             LEFT JOIN scan_runs k ON k.organization_id = a.organization_id AND k.scan_id = s.id AND k.scanner = 'trivy'
             LEFT JOIN LATERAL (SELECT status, error_code FROM scans WHERE organization_id = a.organization_id AND application_id = a.application_id AND resource_id = a.resource_id
                AND requested_ref = r.default_ref AND status <> 'pending' ORDER BY created_at DESC, id DESC LIMIT 1) l ON true
             WHERE a.organization_id = ? AND a.application_id = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)::uuid))",
            [(int) config('guardian.freshness.scan_days'), (int) config('guardian.freshness.knowledge_days'), $this->context->id(), json_encode($applicationIds, JSON_THROW_ON_ERROR)],
        );
        foreach ($rows as $row) {
            $out[$row->application_id][$row->resource_id] = [
                'state' => match (true) {
                    $row->scan_id === null => $row->failed ? 'error' : 'not_evaluated',
                    $row->completeness === 'error' => 'error',
                    $row->stale => 'stale',
                    default => $row->completeness,
                },
                'scan_id' => $row->scan_id, 'observed_at' => $row->started_at, 'knowledge_updated_at' => $row->knowledge_at, 'last_scan_failed' => $row->failed,
            ];
        }

        return $out;
    }

    /**
     * L'état d'une application est celui de son dépôt le moins bien prouvé.
     *
     * @param  array<string, Assessment>  $resources
     * @return Assessment
     */
    public static function combine(array $resources): array
    {
        $states = array_column($resources, 'state');
        $evaluated = array_filter($states, fn ($s) => $s !== 'not_evaluated');
        if ($evaluated === []) {
            return self::NONE;
        }
        $state = array_find(['error', 'stale', 'partial'], fn ($s) => in_array($s, $states, true)) ?? (count($evaluated) < count($states) ? 'partial' : 'complete');
        $observed = array_filter(array_column($resources, 'observed_at'));
        $knowledge = array_filter(array_column($resources, 'knowledge_updated_at'));

        return [
            'state' => $state, 'scan_id' => count($resources) === 1 ? array_values($resources)[0]['scan_id'] : null,
            'observed_at' => $observed === [] ? null : min($observed), 'knowledge_updated_at' => $knowledge === [] ? null : min($knowledge),
            'last_scan_failed' => in_array(true, array_column($resources, 'last_scan_failed'), true),
        ];
    }

    /** @return array<string, int> applications actives par état */
    public function summary(): array
    {
        $ids = DB::table('applications')->whereNull('archived_at')->pluck('id')->all();

        return array_count_values(array_map(fn (array $r) => self::combine($r)['state'], array_values($this->resources($ids))));
    }
}
