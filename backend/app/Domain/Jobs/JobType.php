<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

/** Définition serveur d'un type de mission exécutable. */
final readonly class JobType
{
    /** @param list<string> $capabilities */
    public function __construct(
        public string $name,
        public int $schemaVersion,
        public array $capabilities,
        public int $timeoutSeconds,
        public string $parametersSchema,
        public string $resultSchema,
    ) {}
}
