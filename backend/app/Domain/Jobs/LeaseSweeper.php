<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Audit\Audit;
use App\Domain\Tenancy\TenantDirectory;
use Illuminate\Support\Facades\DB;

/** Clôt les baux expirés et réactive les retries échus. Sûr avec plusieurs schedulers simultanés. */
final class LeaseSweeper
{
    private const int BATCH = 100;

    public function __construct(
        private readonly TenantDirectory $tenants,
        private readonly AttemptOutcome $outcome,
        private readonly Audit $audit,
    ) {}

    public function sweep(): int
    {
        return $this->tenants->each('sweep_leases', function (): int {
            $jobs = DB::select(
                "SELECT j.id, j.status, j.current_attempt_id, j.lease_generation, j.attempts_count, j.max_attempts, j.max_deliveries, j.cancellation_requested_at FROM jobs j
                 JOIN job_attempts t ON t.organization_id = j.organization_id AND t.id = j.current_attempt_id
                 WHERE t.status IN ('leased', 'running') AND (t.lease_expires_at <= clock_timestamp() OR t.hard_deadline_at <= clock_timestamp())
                 ORDER BY t.lease_expires_at LIMIT ".self::BATCH.' FOR UPDATE OF j SKIP LOCKED',
            );
            $count = 0;
            foreach ($jobs as $job) {
                // Relecture sous verrou : un heartbeat a pu prolonger le bail entre-temps.
                $expired = DB::selectOne(
                    "SELECT 1 FROM job_attempts WHERE id = ? AND status IN ('leased', 'running') AND (lease_expires_at <= clock_timestamp() OR hard_deadline_at <= clock_timestamp()) FOR UPDATE",
                    [$job->current_attempt_id],
                );
                if ($expired === null || ! in_array($job->status, ['leased', 'running'], true)) {
                    continue;
                }
                $status = $job->cancellation_requested_at !== null
                    ? $this->outcome->cancelled($job, $job->current_attempt_id)
                    : $this->outcome->failed($job, $job->current_attempt_id, 'expired', 'WORKER_LOST', null, true);
                $this->audit->system('jobs.lease_expired', 'job', $job->id, ['attempt_id' => $job->current_attempt_id, 'job_status' => $status]);
                $count++;
            }

            return $count;
        });
    }

    public function promoteRetries(): int
    {
        return $this->tenants->each('promote_retries', fn (): int => DB::affectingStatement(
            "UPDATE jobs SET status = 'pending', updated_at = clock_timestamp() WHERE id IN (
                SELECT id FROM jobs WHERE status = 'retry_wait' AND available_at <= clock_timestamp() ORDER BY available_at LIMIT ".self::BATCH.' FOR UPDATE SKIP LOCKED)',
        ));
    }
}
