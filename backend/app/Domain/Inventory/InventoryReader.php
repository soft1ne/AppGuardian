<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use App\Infrastructure\Crypto\Redactor;
use Generator;
use JsonException;

/**
 * Lecture ligne à ligne de l'artefact « inventory.ndjson » : la mémoire ne dépend pas de la taille du résultat.
 * Les règles sont celles de results/inventory-line.v1.json, réécrites ici car un validateur générique serait trop lent sur
 * 200 000 lignes ; InventoryReaderTest prouve l'équivalence sur les cas partagés.
 *
 * @phpstan-type Package array{ecosystem: string, name: string, version: string, purl: ?string}
 * @phpstan-type ComponentLine array{kind: 'component', type: string, ecosystem: string, name: string, version: string, purl: ?string, locations: list<string>}
 * @phpstan-type FindingLine array{kind: 'finding', class: string, rule_id: string, aliases: list<string>, severity: string, component: ?Package, location: string, line: ?int, fixed_versions: list<string>, title: ?string}
 */
final class InventoryReader
{
    public const int MAX_LINES = 100_000;

    private const int MAX_LINE_BYTES = 262_144;

    private const string ECOSYSTEM = '/^[a-z0-9][a-z0-9.+-]{0,31}$/D';

    private const array FIELDS = [
        'inventory' => [['kind', 'schema_version', 'components', 'findings'], []],
        'component' => [['kind', 'type', 'ecosystem', 'name', 'version', 'locations'], ['purl']],
        'cve' => [['kind', 'class', 'rule_id', 'severity', 'location', 'component'], ['aliases', 'line', 'fixed_versions', 'title']],
        'secret' => [['kind', 'class', 'rule_id', 'severity', 'location'], ['line']],
    ];

    /**
     * @param  resource  $stream
     * @param  array{components: int, findings: int}  $counts  nombres annoncés dans le résultat signé par le bail
     * @return Generator<int, ComponentLine|FindingLine>
     */
    public function read($stream, array $counts, string $sha256): Generator
    {
        $hash = hash_init('sha256');
        $seen = ['component' => 0, 'finding' => 0];
        $header = false;
        while (($line = fgets($stream, self::MAX_LINE_BYTES)) !== false) {
            hash_update($hash, $line);
            if (! str_ends_with($line, "\n")) {
                throw new InvalidInventory('INVENTORY_INVALID'); // ligne trop longue ou fichier tronqué
            }
            $row = self::parse($line) ?? throw new InvalidInventory('INVENTORY_INVALID');
            if (! $header) {
                if ($row['kind'] !== 'inventory' || $row['components'] !== $counts['components'] || $row['findings'] !== $counts['findings']) {
                    throw new InvalidInventory('INVENTORY_COUNT_MISMATCH');
                }
                $header = true;

                continue;
            }
            $kind = $row['kind'];
            // Ordre imposé : en-tête, composants, constats.
            if ($kind === 'inventory' || ($kind === 'component' && $seen['finding'] > 0) || ++$seen[$kind] > self::MAX_LINES) {
                throw new InvalidInventory('INVENTORY_INVALID');
            }
            /** @var ComponentLine|FindingLine $row */
            yield $row;
        }
        if (! $header || $seen['component'] !== $counts['components'] || $seen['finding'] !== $counts['findings']) {
            throw new InvalidInventory('INVENTORY_COUNT_MISMATCH');
        }
        if (! hash_equals($sha256, hash_final($hash))) {
            throw new InvalidInventory('ARTIFACT_CORRUPTED');
        }
    }

    /** @return array<string, mixed>|null ligne normalisée, ou null si elle ne respecte pas le contrat */
    public static function parse(string $json): ?array
    {
        try {
            $row = json_decode($json, false, 5, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }
        if (! is_object($row)) {
            return null;
        }
        $row = get_object_vars($row);
        $kind = $row['kind'] ?? null;
        $shape = $kind === 'finding' ? ($row['class'] ?? null) : $kind;
        if (! is_string($shape) || ! in_array($kind, ['inventory', 'component', 'finding'], true) || ($kind === 'finding') !== in_array($shape, ['cve', 'secret'], true)
            || ! self::keys($row, ...self::FIELDS[$shape])) {
            return null;
        }

        return match ($kind) {
            'inventory' => $row['schema_version'] === 1 && self::count($row['components']) && self::count($row['findings']) ? $row : null,
            'component' => self::component($row),
            default => self::finding($row),
        };
    }

    /**
     * @param  array<string, mixed>  $row
     * @return array<string, mixed>|null
     */
    private static function component(array $row): ?array
    {
        $package = self::package($row);
        if ($package === null || ! in_array($row['type'], ['library', 'platform'], true) || ! self::texts($row['locations'], 16, 1024)) {
            return null;
        }

        return ['kind' => 'component', 'type' => $row['type']] + $package + ['locations' => array_map(fn (string $l) => self::clean($l, 1024), $row['locations'])];
    }

    /**
     * @param  array<string, mixed>  $row
     * @return array<string, mixed>|null
     */
    private static function finding(array $row): ?array
    {
        $aliases = array_key_exists('aliases', $row) ? $row['aliases'] : []; // null explicite : hors contrat
        $fixed = array_key_exists('fixed_versions', $row) ? $row['fixed_versions'] : [];
        $line = $row['line'] ?? null;
        $component = null;
        if (isset($row['component']) && is_object($row['component'])) {
            $fields = get_object_vars($row['component']);
            $component = self::keys($fields, ['ecosystem', 'name', 'version'], ['purl']) ? self::package($fields) : null;
        }
        if (! self::match('/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/D', $row['rule_id']) || ! in_array($row['severity'], ['critical', 'high', 'medium', 'low', 'unknown'], true)
            || ! self::text($row['location'], 1024) || (array_key_exists('line', $row) && (! is_int($line) || $line < 1 || $line > 100_000_000))
            || (array_key_exists('title', $row) && ! self::text($row['title'], 256))
            || ! is_array($aliases) || count($aliases) > 64 || ! array_all($aliases, fn ($a) => self::match('/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/D', $a))
            || ! self::texts($fixed, 64, 256) || ($row['class'] === 'cve' && $component === null)) {
            return null;
        }

        return [
            'kind' => 'finding', 'class' => $row['class'], 'rule_id' => $row['rule_id'], 'aliases' => array_values($aliases), 'severity' => $row['severity'],
            'component' => $component, 'location' => self::clean($row['location'], 1024), 'line' => $line, 'fixed_versions' => $fixed,
            'title' => isset($row['title']) ? self::clean($row['title'], 256) : null,
        ];
    }

    /**
     * @param  array<string, mixed>  $row
     * @return Package|null
     */
    private static function package(array $row): ?array
    {
        $purl = $row['purl'] ?? null;
        if (! self::match(self::ECOSYSTEM, $row['ecosystem']) || ! self::text($row['name'], 512) || ! self::text($row['version'], 256)
            || (array_key_exists('purl', $row) && (! self::text($purl, 1024) || ! self::match('#^pkg:[a-z0-9.+-]+/#', $purl)))) {
            return null;
        }

        return ['ecosystem' => $row['ecosystem'], 'name' => self::clean($row['name'], 512), 'version' => $row['version'], 'purl' => $purl];
    }

    /**
     * @param  array<string, mixed>  $row
     * @param  list<string>  $required
     * @param  list<string>  $optional
     */
    private static function keys(array $row, array $required, array $optional): bool
    {
        return array_diff($required, array_keys($row)) === [] && array_diff(array_keys($row), $required, $optional) === [];
    }

    /** Seconde barrière : l'agent a déjà expurgé ces textes. */
    private static function clean(string $value, int $max): string
    {
        return mb_substr(Redactor::tokens($value), 0, $max);
    }

    private static function count(mixed $value): bool
    {
        return is_int($value) && $value >= 0 && $value <= self::MAX_LINES;
    }

    private static function match(string $pattern, mixed $value): bool
    {
        return is_string($value) && preg_match($pattern, $value) === 1;
    }

    /** Les caractères de contrôle sont refusés en plus du contrat : PostgreSQL rejette NUL et l'affichage n'en a pas l'usage. */
    private static function text(mixed $value, int $max): bool
    {
        return is_string($value) && $value !== '' && mb_strlen($value) <= $max && preg_match('/[\x00-\x1F\x7F]/', $value) === 0;
    }

    private static function texts(mixed $values, int $count, int $max): bool
    {
        return is_array($values) && count($values) <= $count && array_all($values, fn ($v) => self::text($v, $max));
    }
}
