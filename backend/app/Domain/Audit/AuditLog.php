<?php

declare(strict_types=1);

namespace App\Domain\Audit;

use App\Domain\Tenancy\TenantModel;

final class AuditLog extends TenantModel
{
    public $timestamps = false;
}
