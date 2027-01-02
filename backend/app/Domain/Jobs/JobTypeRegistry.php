<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Jobs\Development\DiagnosticPing;

/** Types exécutables sur cette installation. Un type absent n'est jamais créé ni distribué. */
final class JobTypeRegistry
{
    /** Seul type qui écrit hors d'AppGuardian : toujours dans un pool à part (ADR-036). */
    public const string PUBLISH = 'change.publish';

    /** Types P0 du contrat, autorisables sur un pool avant la livraison de leur handler. */
    private const array CONTRACT_TYPES = ['connection.verify', 'repository.discover', 'repository.scan', 'image.scan', 'sbom.rescan', 'eol.evaluate'];

    /** @var array<string, JobType> */
    private array $types;

    public function __construct(string $environment, bool $developmentTypes)
    {
        $this->types = [
            'connection.verify' => new JobType('connection.verify', 1, [], 120, 'jobs/connection.verify.v1.json', 'results/connection.verify.v1.json'),
            'repository.scan' => new JobType('repository.scan', 1, ['git.fetch.v1', 'trivy.fs.v1', 'syft.dir.v1', 'gitleaks.dir.v1'], 1800, 'jobs/repository.scan.v1.json', 'results/scan-result.v2.json'),
            'sbom.rescan' => new JobType('sbom.rescan', 2, ['trivy.sbom.v1'], 600, 'jobs/sbom.rescan.v2.json', 'results/sbom-evaluation.v1.json'),
            'remediation.resolve' => new JobType('remediation.resolve', 1, ['deps.npm.v1', 'deps.composer.v1'], 900, 'jobs/remediation.resolve.v1.json', 'results/remediation.resolve.v1.json'),
            'remediation.verify' => new JobType('remediation.verify', 1, ['deps.verify.v1', 'trivy.fs.v1'], 1200, 'jobs/remediation.verify.v1.json', 'results/remediation.verify.v1.json'),
            self::PUBLISH => new JobType(self::PUBLISH, 1, ['git.publish.v1'], 600, 'jobs/change.publish.v1.json', 'results/change.publish.v1.json'),
            'change.observe' => new JobType('change.observe', 1, ['git.observe.v1'], 120, 'jobs/change.observe.v1.json', 'results/change.observe.v1.json'),
        ];
        // Double verrou : environnement de développement ET option explicite. Le code est absent de l'image de production.
        if ($developmentTypes && in_array($environment, ['local', 'testing'], true) && class_exists(DiagnosticPing::class)) {
            $this->types['diagnostic.ping'] = DiagnosticPing::definition();
        }
    }

    public function get(string $name): ?JobType
    {
        return $this->types[$name] ?? null;
    }

    public function isAssignable(string $name): bool
    {
        return isset($this->types[$name]) || in_array($name, self::CONTRACT_TYPES, true);
    }

    /**
     * Types que l'agent peut exécuter maintenant.
     *
     * @param  list<string>  $requested
     * @param  list<string>  $allowed
     * @param  list<string>  $capabilities
     * @param  list<int>  $schemaVersions
     * @return list<string>
     */
    public function claimable(array $requested, array $allowed, array $capabilities, array $schemaVersions): array
    {
        return array_keys(array_filter($this->types, fn (JobType $t) => in_array($t->name, $requested, true)
            && in_array($t->name, $allowed, true)
            && in_array($t->schemaVersion, $schemaVersions, true)
            && array_diff($t->capabilities, $capabilities) === []));
    }
}
