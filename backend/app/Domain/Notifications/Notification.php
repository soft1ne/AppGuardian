<?php

declare(strict_types=1);

namespace App\Domain\Notifications;

use App\Domain\Tenancy\TenantModel;

final class Notification extends TenantModel
{
    public const UPDATED_AT = null;

    protected $table = 'notification_events';
}
