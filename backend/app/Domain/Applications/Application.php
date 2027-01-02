<?php

declare(strict_types=1);

namespace App\Domain\Applications;

use App\Domain\Tenancy\TenantModel;
use Carbon\CarbonImmutable;

/**
 * @property int $version
 * @property ?CarbonImmutable $archived_at
 */
final class Application extends TenantModel
{
    protected $attributes = ['exposure' => 'unknown', 'owner_user_id' => null, 'version' => 1, 'archived_at' => null];

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['archived_at' => 'immutable_datetime', 'version' => 'integer'];
    }
}
