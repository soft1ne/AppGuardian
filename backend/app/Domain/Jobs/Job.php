<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Tenancy\TenantModel;
use Illuminate\Database\Eloquent\Relations\HasMany;

/**
 * @property string $status
 * @property string $type
 */
final class Job extends TenantModel
{
    /** @return array<string, string> */
    protected function casts(): array
    {
        return array_fill_keys(['available_at', 'cancellation_requested_at', 'completed_at'], 'immutable_datetime');
    }

    /** @return HasMany<JobAttempt, $this> */
    public function attempts(): HasMany
    {
        return $this->hasMany(JobAttempt::class);
    }
}
