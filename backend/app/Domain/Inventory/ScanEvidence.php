<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

/** Analyse en cours d'enregistrement, telle que la voit le cycle de vie des constats. */
final readonly class ScanEvidence
{
    /** @param array<string, string> $runs identifiant de l'exécution par scanner */
    public function __construct(
        public string $scanId,
        public string $applicationId,
        public string $resourceId,
        public string $ref,
        public string $snapshotId,
        public array $runs,
        public string $startedAt,
        public string $finishedAt,
    ) {}
}
