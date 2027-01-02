<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Audit\Audit;
use App\Infrastructure\Persistence\Outbox;
use Illuminate\Support\Facades\DB;

/** Annulation administrative. À appeler dans le contexte du tenant. */
final class JobCancellation
{
    public function __construct(private readonly Audit $audit, private readonly Outbox $outbox) {}

    /** @return bool vrai si l'annulation est effective, faux si l'agent doit encore s'arrêter */
    public function request(string $jobId, string $reason): bool
    {
        $job = Job::query()->lockForUpdate()->findOrFail($jobId);
        if (in_array($job->status, ['succeeded', 'failed', 'cancelled'], true)) {
            return true;
        }
        $immediate = in_array($job->status, ['pending', 'retry_wait'], true);
        DB::update(
            'UPDATE jobs SET cancellation_requested_at = COALESCE(cancellation_requested_at, clock_timestamp()), updated_at = clock_timestamp()'
            .($immediate ? ", status = 'cancelled', completed_at = clock_timestamp()" : '').' WHERE id = ?',
            [$jobId],
        );
        if ($immediate) {
            $this->outbox->record('job.cancelled', ['job_id' => $jobId]);
        }
        $this->audit->user('jobs.cancel_requested', 'job', $jobId, ['reason' => $reason, 'immediate' => $immediate]);

        return $immediate;
    }
}
