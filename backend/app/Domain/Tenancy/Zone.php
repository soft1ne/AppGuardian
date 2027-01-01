<?php

declare(strict_types=1);

namespace App\Domain\Tenancy;

final class Zone extends TenantModel
{
    protected $attributes = ['trust_level' => 'standard'];
}
