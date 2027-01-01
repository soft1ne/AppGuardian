<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Jobs\Development\DiagnosticPing;

/** Types exécutables sur cette installation. Un type absent n'est jamais créé ni distribué. */
final class JobTypeRegistry
{
    /** Types P0 du contrat, autorisables sur un pool avant la livraison de leur handler. */
    private const array CONTRACT_TYPES = ['connection.verify', 'repository.discover', 'repository.scan', 'image.scan', 'sbom.rescan', 'eol.evaluate'];

    /** @var array<string, JobType> */
    private array $types = [];

    public function __construct(string $environment, bool $developmentTypes)
    {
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
