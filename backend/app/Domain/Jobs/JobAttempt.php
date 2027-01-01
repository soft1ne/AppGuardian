<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Tenancy\TenantModel;

final class JobAttempt extends TenantModel
{
    public $timestamps = false;

    /** @return array<string, string> */
    protected function casts(): array
    {
        return array_fill_keys(['claimed_at', 'started_at', 'last_heartbeat_at', 'lease_expires_at', 'hard_deadline_at', 'finished_at'], 'immutable_datetime');
    }
}
