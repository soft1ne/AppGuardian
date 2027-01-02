<?php

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Identity\User;

final readonly class Tenant
{
    public function __construct(public string $id, public User $owner, public string $zoneId, public string $poolId, public string $applicationId) {}

    public function url(string $path): string
    {
        return "/api/v1/orgs/{$this->id}/{$path}";
    }
}
