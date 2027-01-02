<?php

declare(strict_types=1);

namespace App\Domain\Maintenance;

use App\Domain\Deployment\InService;
use Illuminate\Support\Facades\DB;

/**
 * Le plan tel qu'on l'affiche : actions enregistrées, et tout ce sur quoi elles reposent, relu au même instant.
 *
 * @phpstan-import-type Source from PlanInputs
 * @phpstan-import-type Gap from PlanInputs
 * @phpstan-import-type Place from InService
 */
final class PlanReader
{
    private const int PROBLEMS = 200;

    public function __construct(private readonly InService $inService, private readonly PlanInputs $inputs) {}

    /** @return array{computed_at: ?string, open: list<object>, done: list<object>, sources: list<Source>, places: array<string, Place>, exposures: array<string, array<string, int>>, commits: array<string, ?string>, support: list<object>, gaps: list<Gap>} */
    public function read(string $applicationId): array
    {
        $places = $this->inService->of($applicationId);
        $sources = $this->inputs->sources($applicationId);
        $exposures = [];
        foreach (DB::select("SELECT environment_id, severity, count(*) AS n FROM exposures WHERE application_id = ? AND status = 'open' GROUP BY 1, 2", [$applicationId]) as $e) {
            $exposures[$e->environment_id][$e->severity] = (int) $e->n;
        }

        return [
            'computed_at' => DB::table('application_watch')->where('application_id', $applicationId)->value('planned_at'),
            'open' => DB::select("SELECT * FROM maintenance_actions WHERE application_id = ? AND status = 'open' ORDER BY array_position(ARRAY['now', 'soon', 'later'], horizon), priority DESC, vulnerabilities DESC, action_key", [$applicationId]),
            'done' => DB::select("SELECT * FROM maintenance_actions WHERE application_id = ? AND status = 'done' ORDER BY completed_at DESC LIMIT 20", [$applicationId]),
            'sources' => $sources, 'places' => $places, 'exposures' => $exposures, 'commits' => $this->commits($places),
            'support' => DB::select("SELECT * FROM support_statuses WHERE application_id = ? ORDER BY array_position(ARRAY['ended', 'ending', 'unknown', 'supported'], state), eol_at NULLS LAST, label, version", [$applicationId]),
            'gaps' => $this->inputs->gaps($applicationId, $sources, $places),
        ];
    }

    /**
     * Commit d'où vient chaque version en service, quand la CI l'a indiqué.
     *
     * @param  array<string, Place>  $places
     * @return array<string, ?string> par instantané
     */
    private function commits(array $places): array
    {
        $ids = array_values(array_filter(array_column(array_merge([], ...array_column($places, 'services')), 'snapshot_id')));
        $out = [];
        foreach (DB::select("SELECT s.id, CASE s.scope WHEN 'source' THEN s.immutable_ref ELSE i.commit END AS commit FROM snapshots s LEFT JOIN evidence_imports i ON i.organization_id = s.organization_id AND i.id = s.import_id
            WHERE s.id = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)::uuid))", [json_encode($ids, JSON_THROW_ON_ERROR)]) as $s) {
            $out[$s->id] = $s->commit;
        }

        return $out;
    }

    /**
     * Problèmes que l'action résout, avec le constat qui donne accès aux preuves.
     *
     * @return array{list<array{advisory: string, title: ?string, severity: string, fixed_versions: list<string>, finding_id: ?string, places: list<string>}>, bool}
     */
    public function problems(object $action): array
    {
        [$type, $a, $b] = explode(':', $action->action_key, 3) + ['', '', ''];
        $code = "SELECT f.id AS finding_id, f.rule_id AS advisory, v.title, f.severity, f.fixed_versions, r.display_name AS place, f.severity_rank, c.ecosystem, c.name FROM findings f JOIN resources r ON r.organization_id = f.organization_id AND r.id = f.resource_id
            LEFT JOIN components c ON c.organization_id = f.organization_id AND c.id = f.component_id LEFT JOIN vulnerabilities v ON v.organization_id = f.organization_id AND v.id = f.vulnerability_id
            WHERE f.application_id = :app AND f.status = 'open' AND f.source_ref = r.default_ref";
        $service = "SELECT NULL::uuid AS finding_id, v.advisory_id AS advisory, v.title, e.severity, e.fixed_versions, n.slug || ' / ' || e.component AS place, e.severity_rank, e.ecosystem, e.package AS name FROM exposures e
            JOIN vulnerabilities v ON v.organization_id = e.organization_id AND v.id = e.vulnerability_id JOIN environments n ON n.organization_id = e.organization_id AND n.id = e.environment_id WHERE e.application_id = :app AND e.status = 'open'";
        $system = "('".implode("', '", Planner::SYSTEM)."')";
        $fromCode = Planner::FROM_CODE;
        // Ce qui a sa propre action n'est pas répété ici.
        $rest = "{$service} AND e.component = :a AND NOT EXISTS (SELECT FROM maintenance_actions m WHERE m.organization_id = e.organization_id AND m.application_id = e.application_id AND m.status = 'open' AND m.action_key = left('package:' || e.ecosystem || ':' || e.package, 700))";
        [$sql, $bindings] = match ($type) {
            'package' => ["SELECT * FROM ({$code} AND f.class = 'cve' UNION ALL {$service}) x WHERE ecosystem = :a AND name = :b", ['a' => $a, 'b' => $b]],
            'system' => ["SELECT * FROM ({$rest} AND (e.ecosystem IN {$system} OR NOT {$fromCode})) x", ['a' => $a]],
            'redeploy' => ["SELECT * FROM ({$rest} AND e.ecosystem NOT IN {$system} AND {$fromCode}) x", ['a' => $a]],
            'secret' => ["SELECT * FROM ({$code} AND f.class = 'secret' AND f.resource_id = :a) x", ['a' => $a]],
            default => [null, []],
        };
        if ($sql === null) {
            return [[], false];
        }
        $out = [];
        foreach (DB::select("{$sql} ORDER BY severity_rank DESC, advisory, finding_id NULLS LAST LIMIT 2000", ['app' => $action->application_id] + $bindings) as $row) {
            // Deux secrets de même règle sont deux problèmes ; une même faille vue à deux endroits n'en est qu'un.
            $key = $type === 'secret' ? $row->finding_id : $row->advisory;
            $out[$key] ??= ['advisory' => $row->advisory, 'title' => $row->title, 'severity' => $row->severity, 'fixed_versions' => [], 'finding_id' => $row->finding_id, 'places' => []];
            $out[$key]['fixed_versions'] = array_values(array_unique([...$out[$key]['fixed_versions'], ...(json_decode($row->fixed_versions ?? '[]', true))]));
            if (! in_array($row->place, $out[$key]['places'], true)) {
                $out[$key]['places'][] = $row->place;
            }
        }

        return [array_slice(array_values($out), 0, self::PROBLEMS), count($out) > self::PROBLEMS];
    }
}
