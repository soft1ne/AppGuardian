<?php

declare(strict_types=1);

namespace Tests\Support;

final readonly class Repository
{
    /** @param array{agent_id: string, token: string} $agent */
    public function __construct(public Tenant $tenant, public string $connectionId, public string $resourceId, public array $agent) {}
}
