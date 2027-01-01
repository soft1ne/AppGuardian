<?php

declare(strict_types=1);

namespace App\Domain\Agents;

use App\Domain\Tenancy\TenantModel;

final class AgentPool extends TenantModel
{
    protected $attributes = ['enabled' => true, 'max_concurrency' => 10];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['allowed_job_types' => 'array', 'enabled' => 'boolean', 'max_concurrency' => 'integer'];
    }
}
