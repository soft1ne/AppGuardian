<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Inventory\InvalidInventory;
use App\Domain\Inventory\InventoryReader;
use App\Infrastructure\Contracts\Contracts;
use Tests\TestCase;

/** Le lecteur rapide doit accepter et refuser exactement ce que dit le contrat. */
final class InventoryReaderTest extends TestCase
{
    /** @return list<array{string, bool}> */
    private function cases(): array
    {
        $component = ['kind' => 'component', 'type' => 'library', 'ecosystem' => 'npm', 'name' => 'a', 'version' => '1', 'purl' => 'pkg:npm/a@1', 'locations' => ['x']];
        $cve = ['kind' => 'finding', 'class' => 'cve', 'rule_id' => 'CVE-2026-0001', 'aliases' => ['GHSA-a'], 'severity' => 'high', 'component' => ['ecosystem' => 'npm', 'name' => 'a', 'version' => '1'], 'location' => 'x', 'line' => 1, 'fixed_versions' => ['2'], 'title' => 't'];
        $secret = ['kind' => 'finding', 'class' => 'secret', 'rule_id' => 'r', 'severity' => 'unknown', 'location' => 'x', 'line' => 1];
        $header = ['kind' => 'inventory', 'schema_version' => 1, 'components' => 0, 'findings' => 0];
        $docs = [$component, $cve, $secret, $header, [], ['kind' => 'finding'], ['kind' => 'cve'], ['kind' => ['a']]];
        // Chaque champ est tour à tour retiré puis remplacé par des valeurs limites.
        $values = [null, 0, 1, -1, 1.5, '', 'a', true, [], ['a'], [''], [1], (object) [], (object) ['a' => 1], 'A B', "é'<>", str_repeat('a', 33), str_repeat('a', 129), str_repeat('é', 256), str_repeat('a', 257), str_repeat('a', 513), str_repeat('a', 1025), 'pkg:npm/a', 'https://x', 'cve', 'secret', 'platform', 'critical', 'component', 'inventory', 100_000, 100_001, 100_000_001, array_fill(0, 17, 'a'), array_fill(0, 65, 'a')];
        foreach ([$component, $cve, $secret, $header] as $doc) {
            foreach ([...array_keys($doc), 'inconnu', 'purl', 'title', 'aliases', 'component'] as $field) {
                $docs[] = array_diff_key($doc, [$field => 0]);
                foreach ($values as $value) {
                    $docs[] = [$field => $value] + $doc;
                }
            }
        }
        foreach (array_keys($cve['component']) as $field) {
            foreach ($values as $value) {
                $docs[] = ['component' => [$field => $value] + $cve['component']] + $cve;
            }
        }
        $json = array_map(fn ($d) => json_encode((object) $d, JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION), $docs);
        foreach (json_decode((string) file_get_contents(config('guardian.contracts_path').'/fixtures/schema-cases.json'))->cases as $case) {
            if ($case->schema === 'results/inventory-line.v1.json') {
                $json[] = json_encode($case->document, JSON_THROW_ON_ERROR);
            }
        }

        return array_map(fn (string $j) => [$j, app(Contracts::class)->validateSchema('results/inventory-line.v1.json', json_decode($j)) === []], $json);
    }

    public function test_reader_and_contract_agree(): void
    {
        $valid = 0;
        foreach ($this->cases() as [$json, $expected]) {
            self::assertSame($expected, InventoryReader::parse($json) !== null, $json);
            $valid += (int) $expected;
        }
        self::assertGreaterThan(50, $valid);
        // Plus strict que le contrat sur un point, volontairement : les caractères de contrôle.
        foreach (['\u0000', '\u001b[31m', '\n'] as $control) {
            self::assertNull(InventoryReader::parse('{"kind":"component","type":"library","ecosystem":"npm","name":"a'.$control.'","version":"1","locations":[]}'));
        }
    }

    public function test_structure_of_the_file_is_enforced(): void
    {
        $header = '{"kind":"inventory","schema_version":1,"components":1,"findings":1}'."\n";
        $component = '{"kind":"component","type":"library","ecosystem":"npm","name":"a","version":"1","locations":[]}'."\n";
        $finding = '{"kind":"finding","class":"secret","rule_id":"r","severity":"unknown","location":"x"}'."\n";
        $read = function (string $content, ?string $sha = null): string {
            fwrite($stream = fopen('php://temp', 'r+'), $content);
            rewind($stream);
            try {
                return (string) iterator_count((new InventoryReader)->read($stream, ['components' => 1, 'findings' => 1], $sha ?? hash('sha256', $content)));
            } catch (InvalidInventory $e) {
                return $e->errorCode;
            }
        };
        self::assertSame('2', $read($header.$component.$finding));
        self::assertSame('ARTIFACT_CORRUPTED', $read($header.$component.$finding, hash('sha256', 'autre')));
        self::assertSame('INVENTORY_INVALID', $read($header.$finding.$component));
        self::assertSame('INVENTORY_INVALID', $read($header.$component.rtrim($finding)), 'fichier tronqué');
        self::assertSame('INVENTORY_INVALID', $read($header.$component.'{"kind":"finding","location":"'.str_repeat('a', 300_000)."\"}\n"));
        self::assertSame('INVENTORY_INVALID', $read($header.$header.$component));
        self::assertSame('INVENTORY_COUNT_MISMATCH', $read($header.$component));
        self::assertSame('INVENTORY_COUNT_MISMATCH', $read($component.$finding));
        self::assertSame('INVENTORY_COUNT_MISMATCH', $read(''));
    }
}
