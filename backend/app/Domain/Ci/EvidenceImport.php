<?php

declare(strict_types=1);

namespace App\Domain\Ci;

use App\Domain\Tenancy\TenantModel;

final class EvidenceImport extends TenantModel
{
    public const CREATED_AT = 'received_at';
}
