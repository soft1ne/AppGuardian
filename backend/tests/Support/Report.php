<?php

declare(strict_types=1);

namespace Tests\Support;

/** Résultat d'analyse SYNTHETIC, complet par défaut ; chaque test n'en dégrade qu'un aspect. */
final class Report
{
    public const string SBOM = '{"bomFormat":"CycloneDX","components":[],"dependencies":[],"metadata":{},"specVersion":"1.6","version":1}'."\n";

    /** @var list<array<string, mixed>> */
    public array $components = [];

    /** @var list<array<string, mixed>> */
    public array $findings = [];

    /** @var array<string, array<string, mixed>> */
    public array $scanners;

    /** @var list<string> */
    public array $warnings = [];

    public ?string $sbom = self::SBOM;

    public const string COMMIT = '0123456789abcdef0123456789abcdef01234567';

    public string $commit = self::COMMIT;

    public function __construct(?string $knowledge = null)
    {
        $coverage = ['ecosystems' => ['npm'], 'unsupported' => []];
        $this->scanners = [
            'syft' => ['name' => 'syft', 'version' => '1.58.0', 'status' => 'complete', 'coverage' => $coverage],
            'trivy' => ['name' => 'trivy', 'version' => '0.77.0', 'status' => 'complete', 'coverage' => $coverage, 'knowledge' => ['bundle_id' => 'synthetic-db', 'updated_at' => $knowledge ?? gmdate('Y-m-d\TH:i:s\Z', time() - 3600), 'stale' => false]],
            'gitleaks' => ['name' => 'gitleaks', 'version' => '8.30.1', 'status' => 'complete', 'coverage' => ['ecosystems' => [], 'unsupported' => []]],
            'eol' => ['name' => 'eol', 'version' => 'none', 'status' => 'unsupported', 'error_code' => 'KNOWLEDGE_MISSING', 'coverage' => ['ecosystems' => [], 'unsupported' => []]],
        ];
    }

    public static function make(): self
    {
        return new self;
    }

    public function library(string $name, string $version = '1.0.0', string $type = 'library'): self
    {
        $this->components[] = ['kind' => 'component', 'type' => $type, 'ecosystem' => 'npm', 'name' => $name, 'version' => $version, 'purl' => "pkg:npm/{$name}@{$version}", 'locations' => ['package-lock.json']];

        return $this;
    }

    /** @param array<string, mixed> $override */
    public function cve(string $id, string $name = 'lodash', array $override = []): self
    {
        $this->findings[] = $override + [
            'kind' => 'finding', 'class' => 'cve', 'rule_id' => $id, 'severity' => 'high', 'component' => ['ecosystem' => 'npm', 'name' => $name, 'version' => '1.0.0', 'purl' => "pkg:npm/{$name}@1.0.0"],
            'location' => 'package-lock.json', 'fixed_versions' => ['1.0.1'], 'title' => "SYNTHETIC {$id}",
        ];

        return $this;
    }

    public function secret(string $rule = 'generic-api-key', string $location = 'src/config.js', int $line = 3): self
    {
        $this->findings[] = ['kind' => 'finding', 'class' => 'secret', 'rule_id' => $rule, 'severity' => 'unknown', 'location' => $location, 'line' => $line];

        return $this;
    }

    /** @param array<string, mixed> $change */
    public function scanner(string $name, array $change): self
    {
        $this->scanners[$name] = $change + $this->scanners[$name];

        return $this;
    }

    public function warn(string ...$warnings): self
    {
        $this->warnings = [...$this->warnings, ...$warnings];

        return $this;
    }

    public function at(string $commit): self
    {
        $this->commit = str_pad($commit, 40, '0');

        return $this;
    }

    public function inventory(): string
    {
        $lines = [['kind' => 'inventory', 'schema_version' => 1, 'components' => count($this->components), 'findings' => count($this->findings)], ...$this->components, ...$this->findings];

        return implode('', array_map(fn (array $l) => json_encode($l, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)."\n", $lines));
    }

    /** @return array<string, mixed> */
    public function result(string $inventory, ?string $sbom, ?string $ref): array
    {
        return [
            'schema_version' => 2, 'profile' => 'source-standard-v1', 'snapshot' => ['scope' => 'source', 'immutable_ref' => $this->commit, 'requested_ref' => $ref, 'captured_at' => gmdate('Y-m-d\TH:i:s\Z')],
            'scanners' => array_values($this->scanners), 'artifacts' => ['inventory' => $inventory, 'sbom' => $sbom], 'counts' => ['components' => count($this->components), 'findings' => count($this->findings)], 'warnings' => $this->warnings,
        ];
    }
}
