<?php

declare(strict_types=1);

namespace App\Domain\Maintenance;

use App\Domain\Deployment\InService;
use App\Domain\Tenancy\TenantContext;
use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;

/**
 * Fins de support (ADR-033) : comparaison d'une version et d'une date, sans agent ni réseau. Ce qui ne se compare pas est « inconnu ».
 *
 * @phpstan-import-type Place from InService
 *
 * @phpstan-type Item array{product: string, label: string, version: string, places: array<string, string>}
 */
final class SupportEvaluator
{
    /** Bibliothèques qui ont leur propre calendrier de support. */
    private const array FRAMEWORKS = [
        'composer/laravel/framework' => 'laravel', 'composer/symfony/framework-bundle' => 'symfony', 'npm/vue' => 'vue', 'npm/nuxt' => 'nuxt', 'npm/react' => 'react', 'npm/next' => 'nextjs', 'npm/quasar' => 'quasar', 'pypi/django' => 'django',
    ];

    /** Noms d'image ou de paquet qui diffèrent de l'identifiant du catalogue. */
    private const array ALIASES = ['node' => 'nodejs', 'golang' => 'go', 'postgres' => 'postgresql', 'alpine' => 'alpine-linux', 'php-cli' => 'php', 'php-fpm' => 'php'];

    public function __construct(private readonly TenantContext $context) {}

    /** @param array<string, Place> $places */
    public function evaluate(string $applicationId, array $places): void
    {
        $bundle = DB::selectOne('SELECT bundle_id, expires_at, catalogue, catalogue_updated_at, expires_at <= clock_timestamp() AS stale FROM bundles WHERE active');
        $products = [];
        foreach (json_decode($bundle->catalogue ?? '{"products":[]}')->products as $p) {
            $products[$p->product] = $p;
        }
        $today = CarbonImmutable::parse(DB::selectOne('SELECT clock_timestamp()::date AS d')->d);
        $rows = [];
        foreach ($this->items($applicationId, $places) as $item) {
            $rows[] = self::state($item, $products[$item['product']] ?? null, $bundle, $today) + ['places' => $item['places']] + $item;
        }
        DB::delete('DELETE FROM support_statuses WHERE application_id = ? AND (product, version) NOT IN (SELECT product, version FROM jsonb_to_recordset(?::jsonb) AS x(product text, version text))', [$applicationId, json_encode($rows, JSON_THROW_ON_ERROR)]);
        DB::insert(
            'INSERT INTO support_statuses (organization_id, application_id, product, label, version, cycle, state, eol_at, estimated, reason, latest, places, bundle_id, catalogue_updated_at)
             SELECT ?, ?, x.product, x.label, x.version, x.cycle, x.state, x.eol_at, x.estimated, x.reason, x.latest, x.places, ?, ?
             FROM jsonb_to_recordset(?::jsonb) AS x(product text, label text, version text, cycle text, state text, eol_at date, estimated boolean, reason text, latest text, places jsonb)
             ON CONFLICT (organization_id, application_id, product, version) DO UPDATE SET label = EXCLUDED.label, cycle = EXCLUDED.cycle, state = EXCLUDED.state, eol_at = EXCLUDED.eol_at, estimated = EXCLUDED.estimated,
                reason = EXCLUDED.reason, latest = EXCLUDED.latest, places = EXCLUDED.places, bundle_id = EXCLUDED.bundle_id, catalogue_updated_at = EXCLUDED.catalogue_updated_at, evaluated_at = clock_timestamp()',
            [$this->context->id(), $applicationId, $bundle?->bundle_id, $bundle?->catalogue_updated_at, json_encode(array_map(fn (array $r) => ['places' => array_map(fn (string $k) => ['key' => $k, 'name' => $r['places'][$k]], array_keys($r['places']))] + $r, $rows), JSON_THROW_ON_ERROR)],
        );
    }

    /**
     * @param  Item  $item
     * @return array{cycle: ?string, state: string, eol_at: ?string, estimated: bool, reason: ?string, latest: ?string, label: string}
     */
    private static function state(array $item, ?object $product, ?object $bundle, CarbonImmutable $today): array
    {
        $unknown = fn (string $reason, ?object $c = null): array => ['cycle' => $c?->cycle, 'state' => 'unknown', 'eol_at' => $c?->eol_at, 'estimated' => $c->estimated ?? false, 'reason' => $reason, 'latest' => $c->latest ?? null, 'label' => $product->label ?? $item['label']];
        if ($bundle === null) {
            return $unknown('catalogue_missing');
        }
        if ($product === null) {
            return $unknown('product_unknown');
        }
        // « >=20 », « ^8.2 », « lts/* » ou « latest » : la version réellement utilisée n'est pas connue.
        if (preg_match('/^v?(\d+(?:\.\d+)*)(?:[-+][0-9A-Za-z._-]+)?$/D', $item['version'], $m) !== 1) {
            return $unknown('version_range');
        }
        $parts = explode('.', $m[1]);
        $cycle = null;
        while ($parts !== [] && $cycle === null) {
            $cycle = array_find($product->cycles, fn (object $c) => $c->cycle === implode('.', $parts));
            array_pop($parts);
        }
        if ($cycle === null) {
            return $unknown('cycle_unknown');
        }
        if ($cycle->eol_at === null) {
            return $unknown('date_unknown', $cycle);
        }
        $eol = CarbonImmutable::parse($cycle->eol_at);
        $state = match (true) {
            $eol->lessThanOrEqualTo($today) => 'ended', // une date passée le reste, même avec un catalogue ancien
            $bundle->stale => null,
            $eol->lessThanOrEqualTo($today->addDays(365)) => 'ending',
            default => 'supported',
        };

        return $state === null ? $unknown('catalogue_stale', $cycle)
            : ['cycle' => $cycle->cycle, 'state' => $state, 'eol_at' => $cycle->eol_at, 'estimated' => $cycle->estimated, 'reason' => null, 'latest' => $cycle->latest ?? null, 'label' => $product->label];
    }

    /**
     * @param  array<string, Place>  $places
     * @return list<Item>
     */
    private function items(string $applicationId, array $places): array
    {
        $snapshots = [];
        $incomplete = [];
        foreach (DB::select(
            "SELECT r.id, r.display_name, s.snapshot_id, n.coverage ->> 'status' AS status FROM application_resources a JOIN resources r ON r.organization_id = a.organization_id AND r.id = a.resource_id
             LEFT JOIN LATERAL (SELECT snapshot_id FROM scans WHERE organization_id = a.organization_id AND application_id = a.application_id AND resource_id = r.id AND requested_ref = r.default_ref AND status = 'ingested' ORDER BY started_at DESC, id DESC LIMIT 1) s ON true
             LEFT JOIN snapshots n ON n.organization_id = a.organization_id AND n.id = s.snapshot_id WHERE a.application_id = ?", [$applicationId]) as $r) {
            $key = "code:{$r->id}";
            if ($r->snapshot_id !== null) {
                $snapshots[$r->snapshot_id][$key] = $r->display_name;
            }
            if ($r->status !== 'complete') {
                $incomplete[$key] = true;
            }
        }
        foreach ($places as $place) {
            foreach ($place['services'] as $service) {
                $key = "env:{$place['id']}:{$service['component']}";
                if ($service['snapshot_id'] !== null) {
                    $snapshots[$service['snapshot_id']][$key] = "{$place['slug']} / {$service['component']}";
                }
                if ($service['evaluation']['state'] !== 'complete') {
                    $incomplete[$key] = true;
                }
            }
        }
        /** @var array<string, Item> $items */
        $items = [];
        foreach (DB::select("SELECT x.snapshot_id, c.type, c.ecosystem, c.name, c.version FROM snapshot_components x CROSS JOIN LATERAL (SELECT type, ecosystem, name, version FROM components WHERE organization_id = x.organization_id AND id = x.component_id OFFSET 0) c
            WHERE x.snapshot_id = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)::uuid)) AND (c.type = 'platform' OR c.ecosystem || '/' || c.name = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb))))",
            [json_encode(array_keys($snapshots), JSON_THROW_ON_ERROR), json_encode(array_keys(self::FRAMEWORKS), JSON_THROW_ON_ERROR)]) as $c) {
            $name = basename($c->name);
            $product = $c->type === 'platform' ? (self::ALIASES[$name] ?? $name) : self::FRAMEWORKS["{$c->ecosystem}/{$c->name}"];
            $product = mb_substr($product, 0, 64);
            $items["{$product}\0{$c->version}"] ??= ['product' => $product, 'label' => mb_substr($name, 0, 100), 'version' => $c->version, 'places' => []];
            $items["{$product}\0{$c->version}"]['places'] += $snapshots[$c->snapshot_id];
        }
        // Un lieu dont l'inventaire est incomplet garde ce qu'on y avait vu : ne plus le voir n'est pas une preuve.
        foreach (DB::select('SELECT product, label, version, places FROM support_statuses WHERE application_id = ?', [$applicationId]) as $old) {
            foreach (json_decode($old->places) as $place) {
                if (isset($incomplete[$place->key]) && ! array_any($items, fn (array $i) => $i['product'] === $old->product && isset($i['places'][$place->key]))) {
                    $items["{$old->product}\0{$old->version}"] ??= ['product' => $old->product, 'label' => $old->label, 'version' => $old->version, 'places' => []];
                    $items["{$old->product}\0{$old->version}"]['places'][$place->key] = $place->name;
                }
            }
        }

        return array_values($items);
    }
}
