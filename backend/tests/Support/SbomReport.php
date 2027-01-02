<?php

declare(strict_types=1);

namespace Tests\Support;

/** Évaluation d'une SBOM d'image, SYNTHETIC : Syft 1.58.0 sur Debian, entièrement évaluée par défaut. */
final class SbomReport
{
    /** @var list<array<string, mixed>> */
    public array $components = [];

    /** @var list<array<string, mixed>> */
    public array $findings = [];

    /** @var array<string, mixed> */
    public array $document;

    /** @var array<string, array<string, mixed>> */
    public array $ecosystems;

    /** @var array<string, mixed> */
    public array $scanner;

    public function __construct(?string $digest = null, ?string $knowledge = null)
    {
        $this->document = ['format' => 'cyclonedx-json', 'spec_version' => '1.6', 'generator' => ['name' => 'syft', 'version' => '1.58.0'], 'subject' => ['name' => 'registre.synthetic.test/api', 'digest' => $digest, 'commit' => null], 'system' => ['name' => 'debian', 'version' => '13']];
        $this->ecosystems = ['deb' => ['ecosystem' => 'deb', 'packages' => 10, 'not_evaluated' => 0, 'reasons' => []]];
        $this->scanner = ['name' => 'trivy', 'version' => '0.77.0', 'status' => 'complete', 'knowledge' => ['bundle_id' => 'synthetic-db', 'updated_at' => $knowledge ?? gmdate('Y-m-d\TH:i:s\Z', time() - 3600), 'stale' => false]];
    }

    public function cve(string $id, string $package = 'openssl', string $severity = 'critical', string $ecosystem = 'deb', string $version = '3.0.1', array $fixed = ['3.0.2']): self
    {
        $component = ['ecosystem' => $ecosystem, 'name' => $package, 'version' => $version, 'purl' => "pkg:{$ecosystem}/{$package}@{$version}"];
        $this->components[$package] = ['kind' => 'component', 'type' => 'library', 'locations' => []] + $component;
        $this->findings[] = ['kind' => 'finding', 'class' => 'cve', 'rule_id' => $id, 'severity' => $severity, 'component' => $component, 'location' => 'sbom', 'fixed_versions' => $fixed, 'title' => "SYNTHETIC {$id}"];

        return $this;
    }

    public function platform(string $name, string $version): self
    {
        $this->components["platform:{$name}"] = ['kind' => 'component', 'type' => 'platform', 'ecosystem' => 'runtime', 'name' => $name, 'version' => $version, 'locations' => []];

        return $this;
    }

    public function inventory(): string
    {
        $lines = [['kind' => 'inventory', 'schema_version' => 1, 'components' => count($this->components), 'findings' => count($this->findings)], ...array_values($this->components), ...$this->findings];

        return implode('', array_map(fn (array $l) => json_encode($l, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)."\n", $lines));
    }

    /** @return array<string, mixed> */
    public function result(string $sha256, string $inventory): array
    {
        return [
            'schema_version' => 1, 'profile' => 'sbom-rescan-v1', 'sbom_sha256' => $sha256, 'document' => $this->document, 'conversions' => ['system_source_package'], 'ecosystems' => array_values($this->ecosystems),
            'scanner' => $this->scanner, 'artifacts' => ['inventory' => $inventory], 'counts' => ['components' => count($this->components), 'findings' => count($this->findings)], 'warnings' => [],
        ];
    }
}
