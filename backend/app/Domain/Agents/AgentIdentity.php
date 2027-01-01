<?php

declare(strict_types=1);

namespace App\Domain\Agents;

/** Identité machine dérivée du seul jeton présenté, jamais du corps de la requête. */
final readonly class AgentIdentity
{
    public function __construct(
        public string $organizationId,
        public string $agentId,
        public string $poolId,
        public string $credentialId,
    ) {}
}
