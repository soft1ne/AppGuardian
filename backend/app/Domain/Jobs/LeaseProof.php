<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Agents\AgentIdentity;

/** Ce qu'un agent doit présenter pour toute mutation d'une tentative. */
final readonly class LeaseProof
{
    public function __construct(
        public AgentIdentity $identity,
        public string $jobId,
        public string $attemptId,
        public int $generation,
        #[\SensitiveParameter] public string $leaseToken,
    ) {}
}
