<?php

declare(strict_types=1);

namespace App\Domain\Deployment;

use App\Domain\Evaluation\SnapshotStates;
use Illuminate\Support\Facades\DB;

/**
 * Versions tenues pour en service (ADR-029). Une entrée compte tant qu'aucune preuve de niveau au moins égal ne la suit :
 * une déclaration postérieure à une attestation différente ne l'efface donc pas, et les deux versions comptent.
 *
 * @phpstan-import-type State from SnapshotStates
 *
 * @phpstan-type Service array{component: string, subject: string, image: ?string, reference: string, version: ?string, evidence: string, deployed_at: string, deployment_id: string, snapshot_id: ?string, evaluation: State}
 * @phpstan-type Place array{id: string, slug: string, kind: string, state: 'unknown'|'known'|'divergent', services: list<Service>, components: list<string>}
 */
final class InService
{
    private const array RANK = ['declared' => 1, 'ci_attested' => 2];

    public function __construct(private readonly SnapshotStates $states) {}

    /** @return array<string, Place> par environnement */
    public function of(string $applicationId): array
    {
        $out = [];
        foreach (DB::select("SELECT id, slug, kind FROM environments WHERE application_id = ? ORDER BY array_position(ARRAY['prod', 'preprod', 'staging', 'int', 'dev', 'other'], kind), slug", [$applicationId]) as $e) {
            $out[$e->id] = ['id' => $e->id, 'slug' => $e->slug, 'kind' => $e->kind, 'state' => 'unknown', 'services' => [], 'components' => []];
        }
        $entries = [];
        foreach (DB::select(
            'SELECT DISTINCT ON (d.environment_id, r.component, d.evidence) d.id AS deployment_id, d.environment_id, d.evidence, d.version, d.deployed_at, d.recorded_at, r.component, r.subject, r.image, r.reference
             FROM deployments d JOIN deployment_resources r ON r.organization_id = d.organization_id AND r.deployment_id = d.id
             WHERE d.application_id = ? ORDER BY d.environment_id, r.component, d.evidence, d.deployed_at DESC, d.recorded_at DESC, d.id DESC', [$applicationId]) as $row) {
            $entries[$row->environment_id][$row->component][] = $row;
        }
        $snapshots = $this->snapshots($applicationId, array_merge([], ...array_merge([], ...array_map(array_values(...), array_values($entries)))));
        $states = $this->states->of(array_values($snapshots));
        foreach ($entries as $environment => $components) {
            ksort($components);
            foreach ($components as $component => $rows) {
                $current = self::current($rows);
                $out[$environment]['components'][] = (string) $component;
                $out[$environment]['state'] = count($current) > 1 ? 'divergent' : ($out[$environment]['state'] === 'divergent' ? 'divergent' : 'known');
                foreach ($current as $row) {
                    if ($row->subject === 'removed') {
                        continue;
                    }
                    $snapshot = $snapshots["{$row->subject}:{$row->reference}"] ?? null;
                    $out[$environment]['services'][] = [
                        'component' => $row->component, 'subject' => $row->subject, 'image' => $row->image, 'reference' => $row->reference, 'version' => $row->version, 'evidence' => $row->evidence,
                        'deployed_at' => $row->deployed_at, 'deployment_id' => $row->deployment_id, 'snapshot_id' => $snapshot, 'evaluation' => $states[$snapshot] ?? SnapshotStates::MISSING,
                    ];
                }
            }
        }

        return $out;
    }

    /**
     * @param  list<object>  $rows  dernière entrée de chaque niveau
     * @return list<object>
     */
    private static function current(array $rows): array
    {
        $order = fn (object $r): array => [$r->deployed_at, $r->recorded_at, $r->deployment_id];
        $kept = array_values(array_filter($rows, fn (object $a) => ! array_any($rows, fn (object $b) => $a !== $b && self::RANK[$b->evidence] >= self::RANK[$a->evidence] && $order($b) > $order($a))));
        usort($kept, fn (object $a, object $b) => self::RANK[$b->evidence] <=> self::RANK[$a->evidence]);
        // Une déclaration qui confirme l'attestation n'apporte rien ; la preuve la plus forte reste affichée.
        $seen = [];

        return array_values(array_filter($kept, function (object $r) use (&$seen): bool {
            $key = "{$r->subject}:{$r->reference}";
            $new = ! isset($seen[$key]);
            $seen[$key] = true;

            return $new;
        }));
    }

    /**
     * @param  list<object>  $entries
     * @return array<string, string> instantané par « sujet:référence », limité à cette application
     */
    private function snapshots(string $applicationId, array $entries): array
    {
        $references = array_values(array_unique(array_filter(array_column($entries, 'reference'))));
        $out = [];
        foreach (DB::select(
            "SELECT DISTINCT ON (s.scope, s.immutable_ref) s.id, s.scope, s.immutable_ref FROM snapshots s
             JOIN resources r ON r.organization_id = s.organization_id AND r.id = s.resource_id
             LEFT JOIN evidence_imports i ON i.organization_id = s.organization_id AND i.id = s.import_id
             LEFT JOIN LATERAL (SELECT max(started_at) AS at FROM scans WHERE organization_id = s.organization_id AND snapshot_id = s.id AND application_id = ? AND status = 'ingested') c ON s.scope = 'source'
             WHERE s.immutable_ref = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)))
               AND CASE s.scope WHEN 'source' THEN c.at IS NOT NULL ELSE r.application_id = ? AND i.status <> 'rejected' END
             ORDER BY s.scope, s.immutable_ref, COALESCE(c.at, i.received_at) DESC, s.id DESC",
            [$applicationId, json_encode($references, JSON_THROW_ON_ERROR), $applicationId],
        ) as $row) {
            $out[($row->scope === 'source' ? 'commit' : 'image').':'.$row->immutable_ref] = $row->id;
        }

        return $out;
    }
}
