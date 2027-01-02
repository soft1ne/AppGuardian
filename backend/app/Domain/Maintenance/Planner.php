<?php

declare(strict_types=1);

namespace App\Domain\Maintenance;

use App\Domain\Deployment\InService;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Plan de maintenance d'une application (ADR-039). Calcul déterministe, sans IA : mêmes preuves, même plan, et chaque action cite
 * les règles qui l'ont classée. Une action ne disparaît que si les constats, expositions ou lacunes qui la fondent sont clos.
 *
 * @phpstan-import-type Source from PlanInputs
 * @phpstan-import-type Gap from PlanInputs
 * @phpstan-import-type Place from InService
 *
 * @phpstan-type Target array{ecosystem: string, name: string, label: string, from: list<string>, to: ?string, complete: bool, major: ?bool}
 * @phpstan-type Spot array{scope: string, name: string, environment_id: ?string, environment_kind: ?string, component: ?string, versions: list<string>, evidence: ?string}
 * @phpstan-type Action array{key: string, kind: string, horizon: string, priority: int, severity: string, eligibility: string, vulnerabilities: int, due_at: ?string, rules: list<string>, target: ?Target, places: list<Spot>, limits: list<string>}
 */
final class Planner
{
    public const array SEVERITY = ['critical' => 5, 'high' => 4, 'unknown' => 3, 'medium' => 2, 'low' => 1];

    private const array WEIGHT = ['critical' => 75, 'high' => 55, 'unknown' => 45, 'medium' => 30, 'low' => 10];

    /** Paquets du système d'une image : ils se corrigent ensemble, en reconstruisant l'image. */
    public const array SYSTEM = ['deb', 'apk', 'rpm'];

    /**
     * Cette version du paquet a été vue dans un dépôt de l'application. Sinon elle vient de l'image : corriger ou remettre en ligne
     * le code n'y changerait rien. Exemple courant : les bibliothèques de npm, livrées avec l'image officielle de Node.js.
     */
    public const string FROM_CODE = 'EXISTS (SELECT FROM components c JOIN snapshot_components sc ON sc.organization_id = c.organization_id AND sc.component_id = c.id
        JOIN snapshots s ON s.organization_id = sc.organization_id AND s.id = sc.snapshot_id JOIN application_resources ar ON ar.organization_id = s.organization_id AND ar.resource_id = s.resource_id
        WHERE c.organization_id = e.organization_id AND c.ecosystem = e.ecosystem AND c.name = e.package AND jsonb_exists(e.versions, c.version) AND ar.application_id = e.application_id)';

    /** Écosystèmes que le lot M2 prévoit de savoir corriger. */
    private const array CORRECTABLE = ['npm', 'composer'];

    public function __construct(private readonly TenantContext $context, private readonly PlanInputs $inputs) {}

    /** @param array<string, Place> $places */
    public function rebuild(string $applicationId, array $places): void
    {
        $application = DB::selectOne('SELECT criticality, exposure FROM applications WHERE id = ?', [$applicationId]);
        $sources = $this->inputs->sources($applicationId);
        $gaps = $this->inputs->gaps($applicationId, $sources, $places);
        $production = ! array_any($gaps, fn (array $g) => $g['code'] === 'production_unknown');
        $actions = [
            ...$this->packages($applicationId, $application, $sources, $places, $production),
            ...$this->secrets($applicationId),
            ...$this->support($applicationId, $places, $production),
            ...$this->evidence($gaps),
        ];
        $this->store($applicationId, $actions);
    }

    /**
     * @param  list<Source>  $sources
     * @param  array<string, Place>  $places
     * @return list<Action>
     */
    private function packages(string $applicationId, object $application, array $sources, array $places, bool $production): array
    {
        $groups = [];
        $group = function (string $key, object $row, string $advisory) use (&$groups): void {
            $groups[$key] ??= ['ecosystem' => $row->ecosystem, 'name' => $row->package, 'component' => null, 'severity' => 'low', 'advisories' => [], 'code' => [], 'environments' => [], 'limits' => []];
            $groups[$key]['advisories'][$advisory] = array_values(array_unique([...($groups[$key]['advisories'][$advisory] ?? []), ...json_decode($row->fixed_versions, true)]));
            $groups[$key]['severity'] = self::worst($groups[$key]['severity'], $row->severity);
        };
        $inCode = [];
        foreach (DB::select(
            "SELECT f.rule_id AS advisory, f.severity, f.fixed_versions, f.latest_state, f.latest_reason, c.ecosystem, c.name AS package, c.version, r.id AS resource_id, r.display_name
             FROM findings f JOIN components c ON c.organization_id = f.organization_id AND c.id = f.component_id JOIN resources r ON r.organization_id = f.organization_id AND r.id = f.resource_id
             WHERE f.application_id = ? AND f.class = 'cve' AND f.status = 'open' AND f.source_ref = r.default_ref ORDER BY f.rule_id", [$applicationId]) as $f) {
            $key = "package:{$f->ecosystem}:{$f->package}";
            $inCode[$key] = true;
            $group($key, $f, $f->advisory);
            $groups[$key]['code'][$f->resource_id]['name'] = $f->display_name;
            $groups[$key]['code'][$f->resource_id]['versions'][] = $f->version;
            if ($f->latest_state === 'unknown') {
                $groups[$key]['limits'][] = (string) $f->latest_reason;
            }
        }
        $clean = $this->cleanInCode($sources);
        foreach (DB::select(
            'SELECT v.advisory_id AS advisory, e.environment_id, e.component, e.ecosystem, e.package, e.severity, e.fixed_versions, e.versions, e.reason, '.self::FROM_CODE.' AS from_code
             FROM exposures e JOIN vulnerabilities v ON v.organization_id = e.organization_id AND v.id = e.vulnerability_id WHERE e.application_id = ? AND e.status = \'open\' ORDER BY v.advisory_id', [$applicationId]) as $e) {
            $key = match (true) {
                in_array($e->ecosystem, self::SYSTEM, true) => "system:{$e->component}",
                isset($inCode["package:{$e->ecosystem}:{$e->package}"]) => "package:{$e->ecosystem}:{$e->package}",
                // Le code ne porte plus ce problème, et on l'a vérifié : il reste à mettre en ligne, ou à reconstruire l'image.
                in_array($e->ecosystem, $clean, true) => $e->from_code ? "redeploy:{$e->component}" : "system:{$e->component}",
                default => "package:{$e->ecosystem}:{$e->package}",
            };
            $group($key, $e, $e->advisory);
            $groups[$key]['component'] = $e->component;
            if (in_array($e->ecosystem, self::SYSTEM, true)) {
                $groups[$key]['ecosystem'] = $e->ecosystem;
            }
            $spot = &$groups[$key]['environments']["{$e->environment_id}|{$e->component}"];
            $spot = ['id' => $e->environment_id, 'component' => $e->component, 'versions' => [...($spot['versions'] ?? []), ...json_decode($e->versions, true)], 'severity' => self::worst($spot['severity'] ?? 'low', $e->severity)];
            unset($spot);
            if ($e->reason !== null) {
                $groups[$key]['limits'][] = $e->reason;
            }
        }
        $out = [];
        foreach ($groups as $key => $g) {
            $out[] = $this->package((string) $key, $g, $application, $sources, $places, $production);
        }

        return $out;
    }

    /**
     * @param  array<string, mixed>  $g
     * @param  list<Source>  $sources
     * @param  array<string, Place>  $places
     * @return Action
     */
    private function package(string $key, array $g, object $application, array $sources, array $places, bool $production): array
    {
        [$type] = explode(':', $key, 2);
        $spots = [];
        foreach ($g['code'] as $c) {
            $spots[] = self::spot('code', $c['name'], self::sorted($c['versions']));
        }
        $exposed = null;
        foreach ($g['environments'] as $e) {
            $place = $places[$e['id']];
            $evidence = array_find($place['services'], fn (array $s) => $s['component'] === $e['component'])['evidence'] ?? null;
            $spots[] = ['environment_id' => $e['id'], 'environment_kind' => $place['kind'], 'component' => $e['component'], 'evidence' => $evidence]
                + self::spot('environment', $place['slug'], $type === 'package' ? self::sorted($e['versions']) : []);
            if ($place['kind'] === 'prod') {
                $exposed = self::worst($exposed ?? 'low', $e['severity']);
            }
        }
        $fixes = array_values($g['advisories']);
        $fixable = array_any($fixes, fn (array $f) => $f !== []);
        $target = null;
        if ($type === 'package') {
            $from = self::sorted(array_merge([], ...array_column($spots, 'versions')));
            $target = ['ecosystem' => $g['ecosystem'], 'name' => $g['name'], 'label' => $g['name'], 'from' => $from] + Versions::target($from, $fixes);
        } else {
            $target = ['ecosystem' => $type === 'system' ? $g['ecosystem'] : 'deployment', 'name' => $g['component'], 'label' => $g['component'], 'from' => [], 'to' => null, 'complete' => ! in_array([], $fixes, true), 'major' => null];
        }

        $severity = $g['severity'];
        $rules = [$severity === 'unknown' ? 'severity_unknown' : "severity_{$severity}"];
        $score = self::WEIGHT[$severity];
        $urgent = in_array($severity, ['critical', 'high', 'unknown'], true);
        if ($exposed !== null) {
            $rules[] = 'exposed_in_production';
            $score += 15;
        } elseif (! $production && $severity === 'critical') {
            $rules[] = 'production_unknown';
        }
        if ($application->exposure === 'public') {
            $rules[] = 'public_application';
            $score += 5;
        }
        if (in_array($application->criticality, ['high', 'critical'], true)) {
            $rules[] = 'important_application';
            $score += 5;
        }
        $horizon = match (true) {
            $exposed !== null && self::SEVERITY[$exposed] >= self::SEVERITY['high'], $severity === 'critical' && ! $production => 'now',
            $urgent, $exposed !== null && $exposed !== 'low' => 'soon',
            default => 'later',
        };
        if ($type === 'redeploy') {
            $rules[] = 'fixed_in_code';
        } elseif (! $fixable) {
            $rules[] = 'no_fix_published';
            $horizon = $horizon === 'now' ? 'soon' : $horizon; // rien à appliquer : surveiller ou contourner
        } elseif ($type === 'package' && $target['to'] === null) {
            $g['limits'][] = 'version_not_comparable';
        }
        if ($type !== 'redeploy' && $fixable && in_array([], $fixes, true)) {
            $g['limits'][] = 'some_without_fix';
        }

        return [
            'key' => mb_substr($key, 0, 700), 'kind' => ['package' => 'upgrade_package', 'system' => 'upgrade_system', 'redeploy' => 'redeploy'][$type], 'horizon' => $horizon, 'priority' => min(100, $score), 'severity' => $severity,
            'eligibility' => match (true) {
                $type === 'redeploy' => 'deployment_required',
                $type === 'system' => 'system_package',
                ! $fixable => 'no_fix_known',
                $sources === [] || $g['code'] === [] => 'source_unknown',
                ! in_array($g['ecosystem'], self::CORRECTABLE, true) => 'ecosystem_unsupported',
                $target['to'] === null => 'no_fix_known',
                default => 'eligible',
            },
            'vulnerabilities' => count($g['advisories']), 'due_at' => null, 'rules' => $rules, 'target' => $target, 'places' => $spots, 'limits' => self::sorted($g['limits']),
        ];
    }

    /**
     * Écosystèmes dont l'absence de constat dans le code est prouvée, pour tous les dépôts de l'application.
     *
     * @param  list<Source>  $sources
     * @return list<string>
     */
    private function cleanInCode(array $sources): array
    {
        $covered = null;
        foreach ($sources as $s) {
            $usable = in_array($s['evaluation']['state'], ['complete', 'partial'], true) && in_array($s['assessment']['state'], ['complete', 'partial'], true) && ! $s['assessment']['last_scan_failed'];
            $here = $usable ? array_keys(array_filter($s['evaluation']['ecosystems'], fn (array $e) => $e['state'] === 'complete')) : [];
            $covered = $covered === null ? $here : array_intersect($covered, $here);
        }

        return array_values($covered ?? []);
    }

    /** @return list<Action> */
    private function secrets(string $applicationId): array
    {
        $rows = DB::select("SELECT r.id, r.display_name, count(*) AS n FROM findings f JOIN resources r ON r.organization_id = f.organization_id AND r.id = f.resource_id
            WHERE f.application_id = ? AND f.class = 'secret' AND f.status = 'open' AND f.source_ref = r.default_ref GROUP BY 1, 2 ORDER BY 2", [$applicationId]);

        return array_map(fn (object $r) => self::action("secret:{$r->id}", 'replace_secret', 'now', 85, 'unknown', 'human_only', ['secret_in_code'], [self::spot('code', $r->display_name)], ['revocation_not_verified'], (int) $r->n), $rows);
    }

    /**
     * @param  array<string, Place>  $places
     * @return list<Action>
     */
    private function support(string $applicationId, array $places, bool $production): array
    {
        $out = [];
        foreach (DB::select("SELECT product, label, version, state, eol_at, estimated, latest, places, (eol_at - clock_timestamp()::date) AS days FROM support_statuses WHERE application_id = ? AND state IN ('ended', 'ending') ORDER BY product, version", [$applicationId]) as $s) {
            $spots = [];
            foreach (json_decode($s->places) as $p) {
                [$scope, $id, $component] = explode(':', $p->key.'::', 4);
                $place = $scope === 'env' ? ($places[$id] ?? null) : null;
                $spots[] = $place === null ? self::spot('code', $p->name, [$s->version])
                    : ['environment_id' => $id, 'environment_kind' => $place['kind'], 'component' => $component, 'evidence' => array_find($place['services'], fn (array $v) => $v['component'] === $component)['evidence'] ?? null] + self::spot('environment', $place['slug'], [$s->version]);
            }
            $inProduction = array_any($spots, fn (array $p) => $p['environment_kind'] === 'prod');
            $ended = $s->state === 'ended';
            $near = (int) $s->days <= 90;
            $rules = [$ended ? 'support_ended' : ($near ? 'support_ends_within_90_days' : 'support_ends_within_a_year')];
            if ($inProduction) {
                $rules[] = 'used_in_production';
            } elseif (! $production) {
                $rules[] = 'production_unknown';
            }
            $out[] = [
                'target' => ['ecosystem' => 'runtime', 'name' => $s->product, 'label' => $s->label, 'from' => [$s->version], 'to' => null, 'complete' => true, 'major' => true], 'due_at' => $s->eol_at,
            ] + self::action("support:{$s->product}:{$s->version}", 'upgrade_runtime', $ended ? ($inProduction || ! $production ? 'now' : 'soon') : ($near ? 'soon' : 'later'),
                ($ended ? 60 : ($near ? 45 : 20)) + ($inProduction ? 15 : 0), $ended ? 'high' : ($near ? 'medium' : 'low'), 'runtime_change', $rules, $spots, $s->estimated ? ['date_estimated'] : []);
        }

        return $out;
    }

    /**
     * Ce qui manque pour conclure est aussi une action : apporter la preuve, ou remettre la veille en marche.
     *
     * @param  list<Gap>  $gaps
     * @return list<Action>
     */
    private function evidence(array $gaps): array
    {
        $codes = [];
        foreach ($gaps as $g) {
            $codes[$g['code']][] = (string) $g['place'];
        }
        $out = [];
        $spots = fn (string ...$wanted): array => array_map(fn (string $p) => self::spot('code', $p), array_values(array_unique(array_merge([], ...array_map(fn (string $c) => $codes[$c] ?? [], $wanted)))));
        foreach (['source' => ['no_repository', 'source_not_scanned'], 'production' => ['production_unknown'], 'inventory' => ['version_without_inventory']] as $name => $wanted) {
            $found = array_values(array_intersect($wanted, array_keys($codes)));
            if ($found !== []) {
                $out[] = self::action("evidence:{$name}", 'provide_evidence', 'soon', 40, 'unknown', 'human_only', $found, array_values(array_filter($spots(...$found), fn (array $s) => $s['name'] !== '')));
            }
        }
        $broken = array_values(array_intersect(['source_scan_failed', 'source_last_scan_failed', 'source_stale', 'evaluation_stale', 'evaluation_failed'], array_keys($codes)));
        if ($broken !== []) {
            $out[] = self::action('watch', 'restore_watch', 'now', 70, 'unknown', 'human_only', $broken, $spots(...$broken));
        }

        return $out;
    }

    /** @param list<Action> $actions */
    private function store(string $applicationId, array $actions): void
    {
        $json = json_encode(array_map(fn (array $a) => ['id' => (string) Str::uuid7()] + $a, $actions), JSON_THROW_ON_ERROR);
        DB::insert(
            "INSERT INTO maintenance_actions AS m (id, organization_id, application_id, action_key, kind, horizon, priority, severity, eligibility, vulnerabilities, due_at, rules, target, places, limits)
             SELECT x.id, ?, ?, x.key, x.kind, x.horizon, x.priority, x.severity, x.eligibility, x.vulnerabilities, x.due_at, x.rules, NULLIF(x.target, 'null'), x.places, x.limits
             FROM jsonb_to_recordset(?::jsonb) AS x(id uuid, key text, kind text, horizon text, priority smallint, severity text, eligibility text, vulnerabilities int, due_at date, rules jsonb, target jsonb, places jsonb, limits jsonb)
             ON CONFLICT (organization_id, application_id, action_key) WHERE status = 'open' DO UPDATE SET horizon = EXCLUDED.horizon, priority = EXCLUDED.priority, severity = EXCLUDED.severity, eligibility = EXCLUDED.eligibility,
                vulnerabilities = EXCLUDED.vulnerabilities, due_at = EXCLUDED.due_at, rules = EXCLUDED.rules, target = EXCLUDED.target, places = EXCLUDED.places, limits = EXCLUDED.limits, updated_at = clock_timestamp()",
            [$this->context->id(), $applicationId, $json],
        );
        DB::update(
            "UPDATE maintenance_actions SET status = 'done', completed_at = clock_timestamp(), updated_at = clock_timestamp() WHERE application_id = ? AND status = 'open' AND action_key NOT IN (SELECT x.key FROM jsonb_to_recordset(?::jsonb) AS x(key text))",
            [$applicationId, $json],
        );
    }

    /**
     * @param  list<string>  $rules
     * @param  list<Spot>  $places
     * @param  list<string>  $limits
     * @return Action
     */
    private static function action(string $key, string $kind, string $horizon, int $priority, string $severity, string $eligibility, array $rules, array $places, array $limits = [], int $vulnerabilities = 0): array
    {
        return compact('key', 'kind', 'horizon', 'priority', 'severity', 'eligibility', 'vulnerabilities', 'rules', 'places', 'limits') + ['due_at' => null, 'target' => null];
    }

    /**
     * @param  list<string>  $versions
     * @return Spot
     */
    private static function spot(string $scope, string $name, array $versions = []): array
    {
        return ['scope' => $scope, 'name' => $name, 'environment_id' => null, 'environment_kind' => null, 'component' => null, 'versions' => $versions, 'evidence' => null];
    }

    private static function worst(string $a, string $b): string
    {
        return self::SEVERITY[$a] >= self::SEVERITY[$b] ? $a : $b;
    }

    /**
     * @param  list<string>  $values
     * @return list<string>
     */
    private static function sorted(array $values): array
    {
        $values = array_values(array_unique($values));
        sort($values);

        return $values;
    }
}
