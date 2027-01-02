<?php

declare(strict_types=1);

namespace App\Domain\Deployment;

use App\Domain\Tenancy\TenantContext;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Recalcule les expositions d'une application à partir des versions en service et de leurs évaluations.
 * Idempotent : rejoué sans preuve nouvelle, il ne change rien. Une exposition ne se ferme que si chaque version
 * en service est évaluée, pour cet écosystème, dans des conditions au moins aussi bonnes que lorsqu'elle a été vue.
 *
 * @phpstan-import-type Service from InService
 * @phpstan-import-type Place from InService
 */
final class ExposureReconciler
{
    private const array SEVERITY = ['critical' => 5, 'high' => 4, 'unknown' => 3, 'medium' => 2, 'low' => 1];

    public function __construct(private readonly TenantContext $context) {}

    /** @param array<string, Place> $places */
    public function reconcile(string $applicationId, array $places): void
    {
        $snapshots = [];
        foreach ($places as $place) {
            foreach ($place['services'] as $service) {
                if ($service['snapshot_id'] !== null) {
                    $snapshots[] = $service['snapshot_id'];
                }
            }
        }
        $vulnerable = $this->vulnerable($snapshots);
        /** @var array<string, array<string, mixed>> $present */
        $present = [];
        foreach ($places as $environmentId => $place) {
            foreach ($place['services'] as $service) {
                foreach ($vulnerable[$service['snapshot_id'] ?? ''] ?? [] as $v) {
                    $key = implode("\0", [$environmentId, $service['component'], $v->vulnerability_id, $v->ecosystem, $v->name]);
                    $row = $present[$key] ?? [
                        'id' => (string) Str::uuid7(), 'environment_id' => $environmentId, 'component' => $service['component'], 'vulnerability_id' => $v->vulnerability_id, 'ecosystem' => $v->ecosystem, 'package' => $v->name,
                        'versions' => [], 'severity' => $v->severity, 'fixed_versions' => [], 'present_references' => [], 'scanner_version' => $service['evaluation']['scanner_version'], 'knowledge_at' => $service['evaluation']['knowledge_at'], 'seen_at' => $v->seen_at,
                    ];
                    $row['versions'] = self::union($row['versions'], [$v->version]);
                    $row['fixed_versions'] = self::union($row['fixed_versions'], json_decode($v->fixed_versions, true));
                    $row['present_references'] = self::union($row['present_references'], [$service['reference']]);
                    $row['seen_at'] = max($row['seen_at'], $v->seen_at);
                    if (self::SEVERITY[$v->severity] > self::SEVERITY[$row['severity']]) {
                        $row['severity'] = $v->severity;
                    }
                    $present[$key] = $row;
                }
            }
        }
        foreach (array_chunk($present, 500) as $batch) {
            $this->open($applicationId, $batch);
        }
        $this->settle($applicationId, $places, $present);
    }

    /** @param list<array<string, mixed>> $rows */
    private function open(string $applicationId, array $rows): void
    {
        DB::insert(
            "INSERT INTO exposures AS e (id, organization_id, application_id, environment_id, component, vulnerability_id, ecosystem, package, versions, severity, fixed_versions, present_references, present_scanner_version, present_knowledge_at, first_seen_at, last_seen_at)
             SELECT x.id, ?, ?, x.environment_id, x.component, x.vulnerability_id, x.ecosystem, x.package, x.versions, x.severity, x.fixed_versions, x.present_references, x.scanner_version, x.knowledge_at, x.seen_at, x.seen_at
             FROM jsonb_to_recordset(?::jsonb) AS x(id uuid, environment_id uuid, component text, vulnerability_id uuid, ecosystem text, package text, versions jsonb, severity text, fixed_versions jsonb, present_references jsonb, scanner_version text, knowledge_at timestamptz, seen_at timestamptz)
             ON CONFLICT (environment_id, component, vulnerability_id, ecosystem, package, organization_id) DO UPDATE SET versions = EXCLUDED.versions, severity = EXCLUDED.severity, fixed_versions = EXCLUDED.fixed_versions,
                present_references = EXCLUDED.present_references, present_scanner_version = EXCLUDED.present_scanner_version, present_knowledge_at = GREATEST(e.present_knowledge_at, EXCLUDED.present_knowledge_at),
                last_seen_at = GREATEST(e.last_seen_at, EXCLUDED.last_seen_at), status = 'open', closed_at = NULL, reason = NULL, updated_at = clock_timestamp()
             WHERE (e.status, e.reason, e.versions, e.severity, e.fixed_versions, e.present_references, e.last_seen_at) IS DISTINCT FROM ('open', NULL, EXCLUDED.versions, EXCLUDED.severity, EXCLUDED.fixed_versions, EXCLUDED.present_references, EXCLUDED.last_seen_at)",
            [$this->context->id(), $applicationId, json_encode($rows, JSON_THROW_ON_ERROR)],
        );
    }

    /**
     * Expositions ouvertes que plus aucune version en service ne montre.
     *
     * @param  array<string, Place>  $places
     * @param  array<string, array<string, mixed>>  $present
     */
    private function settle(string $applicationId, array $places, array $present): void
    {
        $changes = [];
        foreach (DB::select("SELECT id, environment_id, component, vulnerability_id, ecosystem, package, reason, present_references, present_scanner_version, present_knowledge_at FROM exposures WHERE application_id = ? AND status = 'open'", [$applicationId]) as $e) {
            if (isset($present[implode("\0", [$e->environment_id, $e->component, $e->vulnerability_id, $e->ecosystem, $e->package])])) {
                continue;
            }
            $reason = null;
            foreach ($places[$e->environment_id]['services'] ?? [] as $service) {
                if ($service['component'] === $e->component) {
                    $reason ??= $this->doubt($e, $service);
                }
            }
            if ($reason === null || $reason !== $e->reason) {
                $changes[] = ['id' => $e->id, 'reason' => $reason];
            }
        }
        foreach (array_chunk($changes, 500) as $batch) {
            DB::update(
                "UPDATE exposures e SET status = CASE WHEN x.reason IS NULL THEN 'closed' ELSE 'open' END, closed_at = CASE WHEN x.reason IS NULL THEN clock_timestamp() END, reason = x.reason, updated_at = clock_timestamp()
                 FROM jsonb_to_recordset(?::jsonb) AS x(id uuid, reason text) WHERE e.id = x.id",
                [json_encode($batch, JSON_THROW_ON_ERROR)],
            );
        }
    }

    /**
     * Motif qui empêche cette version de prouver l'absence du problème ; null si la preuve est suffisante.
     *
     * @param  Service  $service
     */
    private function doubt(object $exposure, array $service): ?string
    {
        $evaluation = $service['evaluation'];
        $ecosystem = $evaluation['ecosystems'][$exposure->ecosystem] ?? null;

        return match (true) {
            $evaluation['state'] === 'missing' => 'version_not_evaluated',
            $evaluation['state'] === 'pending' => 'evaluation_pending',
            $evaluation['state'] === 'error' => 'evaluation_failed',
            $evaluation['state'] === 'stale' => 'knowledge_stale',
            $ecosystem === null => 'ecosystem_not_covered',
            $ecosystem['state'] !== 'complete' => 'coverage_partial',
            ! self::atLeast($evaluation['scanner_version'], $exposure->present_scanner_version) => 'scanner_older',
            $exposure->present_knowledge_at !== null && $evaluation['knowledge_at'] < $exposure->present_knowledge_at => 'knowledge_older',
            // Un artefact est immuable : seul le retrait de l'avis, constaté sur ce même instantané, peut l'innocenter.
            in_array($service['reference'], json_decode($exposure->present_references, true), true) && ! $this->withdrawn($service['snapshot_id'], $exposure) => 'same_artifact',
            default => null,
        };
    }

    private function withdrawn(?string $snapshotId, object $e): bool
    {
        return DB::selectOne('SELECT 1 FROM snapshot_vulnerabilities k JOIN components c ON c.organization_id = k.organization_id AND c.id = k.component_id
            WHERE k.snapshot_id = ? AND k.vulnerability_id = ? AND c.ecosystem = ? AND c.name = ? AND k.withdrawn_at IS NOT NULL LIMIT 1', [$snapshotId, $e->vulnerability_id, $e->ecosystem, $e->package]) !== null;
    }

    /**
     * @param  list<string>  $snapshotIds
     * @return array<string, list<object>>
     */
    private function vulnerable(array $snapshotIds): array
    {
        $out = [];
        foreach (DB::select(
            'SELECT k.snapshot_id, k.vulnerability_id, k.severity, k.fixed_versions, c.ecosystem, c.name, c.version, e.finished_at AS seen_at
             FROM snapshot_vulnerabilities k CROSS JOIN LATERAL (SELECT ecosystem, name, version FROM components WHERE organization_id = k.organization_id AND id = k.component_id OFFSET 0) c JOIN evaluations e ON e.organization_id = k.organization_id AND e.id = k.last_evaluation_id
             WHERE k.snapshot_id = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)::uuid)) AND k.withdrawn_at IS NULL',
            [json_encode(array_values(array_unique($snapshotIds)), JSON_THROW_ON_ERROR)],
        ) as $row) {
            $out[$row->snapshot_id][] = $row;
        }

        return $out;
    }

    private static function atLeast(?string $version, string $reference): bool
    {
        $numeric = fn (?string $v): bool => $v !== null && preg_match('/^\d{1,6}(\.\d{1,6}){0,3}$/D', $v) === 1;

        return $version === $reference || ($numeric($version) && $numeric($reference) && version_compare((string) $version, $reference, '>='));
    }

    /**
     * @param  list<string>  $a
     * @param  list<string>  $b
     * @return list<string>
     */
    private static function union(array $a, array $b): array
    {
        $out = array_values(array_unique([...$a, ...$b]));
        sort($out);

        return $out;
    }
}
