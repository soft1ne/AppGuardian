<?php

declare(strict_types=1);

namespace App\Domain\Ci;

/** Identité prouvée d'une CI : une seule application, des droits explicites. */
final readonly class MachineIdentity
{
    /** @param list<string> $abilities */
    public function __construct(public string $organizationId, public string $tokenId, public string $applicationId, public string $poolId, public array $abilities) {}
}
