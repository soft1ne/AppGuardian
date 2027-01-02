<?php

declare(strict_types=1);

namespace App\Http;

use App\Domain\Ci\EvidenceImport;
use App\Domain\Ci\MachineToken;
use App\Domain\Deployment\Deployment;
use App\Domain\Deployment\Exposure;
use App\Domain\Deployment\InService;
use App\Domain\Evaluation\SnapshotStates;
use App\Domain\Maintenance\PlanInputs;
use App\Domain\Notifications\Notification;
use Illuminate\Database\Eloquent\Model;

/**
 * Représentations publiques du plan de maintenance et de ses preuves, champ par champ.
 *
 * @phpstan-import-type State from SnapshotStates
 * @phpstan-import-type Source from PlanInputs
 * @phpstan-import-type Gap from PlanInputs
 * @phpstan-import-type Place from InService
 */
final class PresentMaintenance
{
    /**
     * @param  array{computed_at: ?string, open: list<object>, done: list<object>, sources: list<Source>, places: array<string, Place>, exposures: array<string, array<string, int>>, commits: array<string, ?string>, support: list<object>, gaps: list<Gap>}  $plan
     * @return array<string, mixed>
     */
    public static function plan(string $applicationId, array $plan): array
    {
        $horizons = array_count_values(array_column($plan['open'], 'horizon'));
        $heads = array_values(array_filter(array_column($plan['sources'], 'commit')));

        return [
            'application_id' => $applicationId, 'computed_at' => Present::time($plan['computed_at']),
            'summary' => ['now' => $horizons['now'] ?? 0, 'soon' => $horizons['soon'] ?? 0, 'later' => $horizons['later'] ?? 0, 'not_evaluated' => count($plan['gaps'])],
            'actions' => array_map(self::action(...), $plan['open']), 'completed' => array_map(self::action(...), $plan['done']),
            'sources' => array_map(fn (array $s) => [
                'resource_id' => $s['id'], 'name' => $s['name'], 'commit' => $s['commit'], 'state' => $s['assessment']['state'], 'observed_at' => Present::time($s['assessment']['observed_at']), 'evaluation' => self::evaluation($s['evaluation']),
            ], $plan['sources']),
            'environments' => array_map(fn (array $p) => [
                'id' => $p['id'], 'slug' => $p['slug'], 'kind' => $p['kind'], 'state' => $p['state'], 'open_exposures' => (object) ($plan['exposures'][$p['id']] ?? []),
                'services' => array_map(function (array $s) use ($plan, $heads): array {
                    $commit = $s['subject'] === 'commit' ? $s['reference'] : ($plan['commits'][$s['snapshot_id'] ?? ''] ?? null);

                    return [
                        'component' => $s['component'], 'subject' => $s['subject'], 'image' => $s['image'], 'reference' => $s['reference'], 'version' => $s['version'], 'evidence' => $s['evidence'],
                        'deployed_at' => Present::time($s['deployed_at']), 'evaluation' => self::evaluation($s['evaluation']), 'state' => $s['evaluation']['state'],
                        'matches_source' => $commit === null || $heads === [] ? null : in_array($commit, $heads, true),
                    ];
                }, $p['services']),
            ], array_values($plan['places'])),
            'support' => array_map(fn (object $s) => [
                'product' => $s->product, 'label' => $s->label, 'version' => $s->version, 'cycle' => $s->cycle, 'state' => $s->state, 'eol_at' => $s->eol_at, 'estimated' => $s->estimated, 'reason' => $s->reason, 'latest' => $s->latest,
                'places' => array_column(json_decode($s->places, true), 'name'), 'catalogue_updated_at' => Present::time($s->catalogue_updated_at), 'evaluated_at' => Present::time($s->evaluated_at),
            ], $plan['support']),
            'not_evaluated' => $plan['gaps'],
        ];
    }

    /** @return array<string, mixed> */
    public static function action(object $a): array
    {
        return [
            'id' => $a->id, 'kind' => $a->kind, 'horizon' => $a->horizon, 'priority' => (int) $a->priority, 'severity' => $a->severity, 'rules' => json_decode($a->rules), 'target' => json_decode($a->target ?? 'null'),
            'places' => json_decode($a->places), 'vulnerabilities' => (int) $a->vulnerabilities, 'due_at' => $a->due_at, 'limits' => json_decode($a->limits), 'eligibility' => $a->eligibility, 'status' => $a->status,
            'first_seen_at' => Present::time($a->first_seen_at), 'completed_at' => Present::time($a->completed_at),
        ];
    }

    /**
     * @param  State|null  $s
     * @return array<string, mixed>|null
     */
    public static function evaluation(?array $s): ?array
    {
        return $s === null || $s['id'] === null ? null : [
            'id' => $s['id'], 'origin' => $s['origin'], 'state' => $s['state'], 'scanner_version' => $s['scanner_version'], 'knowledge_bundle_id' => $s['bundle_id'], 'knowledge_updated_at' => Present::time($s['knowledge_at']),
            'evaluated_at' => Present::time($s['finished_at']), 'ecosystems' => array_map(fn (string $name) => ['ecosystem' => $name] + $s['ecosystems'][$name], array_keys($s['ecosystems'])), 'limits' => $s['limits'],
        ];
    }

    /**
     * @param  array<string, list<object>>  $resources
     * @param  array<string, true>  $current
     * @return array<string, mixed>
     */
    public static function deployment(Deployment $m, array $resources, array $current): array
    {
        return self::pick($m, ['id', 'application_id', 'environment_id', 'environment_slug', 'evidence', 'version', 'author'], ['deployed_at', 'recorded_at']) + [
            'resources' => array_map(fn (object $r) => ['component' => $r->component, 'subject' => $r->subject, 'image' => $r->image, 'reference' => $r->reference, 'in_service' => isset($current["{$r->deployment_id}:{$r->component}"])], $resources[$m->id] ?? []),
        ];
    }

    /** @return array<string, mixed> */
    public static function exposure(Exposure $m): array
    {
        return self::pick($m, ['id', 'environment_id', 'environment_slug', 'environment_kind', 'component', 'advisory', 'title', 'severity', 'ecosystem', 'package', 'status', 'reason'], ['first_seen_at', 'last_seen_at', 'closed_at'])
            + ['versions' => json_decode((string) $m->getRawOriginal('versions')), 'fixed_versions' => json_decode((string) $m->getRawOriginal('fixed_versions'))];
    }

    /**
     * @param  State|null  $state
     * @return array<string, mixed>
     */
    public static function import(EvidenceImport $m, ?array $state): array
    {
        return self::pick($m, ['id', 'application_id', 'image', 'commit', 'pipeline', 'sha256', 'size_bytes', 'status', 'error_code', 'generator', 'spec_version', 'subject_verified'], ['received_at'])
            + ['digest' => 'sha256:'.$m->getAttribute('digest'), 'evaluation' => self::evaluation($state)];
    }

    /** @return array<string, mixed> */
    public static function token(MachineToken $m, ?string $plain = null): array
    {
        return self::pick($m, ['id', 'name', 'application_id', 'application_name', 'pool_id', 'status'], ['last_used_at', 'expires_at', 'created_at']) + ['abilities' => json_decode((string) $m->getRawOriginal('abilities')), 'token' => $plain];
    }

    /** @return array<string, mixed> */
    public static function notification(Notification $m): array
    {
        return self::pick($m, ['id', 'application_id', 'application_name', 'kind', 'severity', 'subject'], ['acknowledged_at', 'created_at', 'closed_at'])
            + ['data' => (object) json_decode((string) $m->getRawOriginal('data'), true), 'status' => $m->getAttribute('closed_at') === null ? 'open' : 'closed'];
    }

    /**
     * @param  list<string>  $fields
     * @param  list<string>  $times
     * @return array<string, mixed>
     */
    private static function pick(Model $m, array $fields, array $times): array
    {
        $out = [];
        foreach ($fields as $field) {
            $out[$field] = $m->getAttribute($field);
        }
        foreach ($times as $field) {
            $out[$field] = Present::time($m->getAttribute($field));
        }

        return $out;
    }
}
