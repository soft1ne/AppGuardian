<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Infrastructure\Persistence\Outbox;
use Illuminate\Support\Facades\DB;

/** Fins de tentative sans succès. L'appelant détient le verrou de la mission. */
final class AttemptOutcome
{
    public function __construct(private readonly Outbox $outbox) {}

    /**
     * @param  'failed'|'expired'  $attemptStatus
     * @return string nouvel état de la mission
     */
    public function failed(object $job, string $attemptId, string $attemptStatus, string $code, ?string $detail, bool $retryable): string
    {
        // Deux bornes indépendantes (ADR-030) : exécutions démarrées, et attributions quelle qu'en soit l'issue.
        // La seconde arrête une mission que personne ne démarre jamais : c'est elle qui exclut un rejeu infini.
        $deliveries = (int) $job->lease_generation;
        $exhausted = $retryable && $deliveries >= $job->max_deliveries;
        $this->finish($attemptId, $attemptStatus, $exhausted && $code === 'WORKER_LOST' && $job->status === 'leased' ? 'DELIVERY_EXHAUSTED' : $code, $detail);
        if ($retryable && ! $exhausted && $job->attempts_count < $job->max_attempts) {
            DB::update(
                "UPDATE jobs SET status = 'retry_wait', available_at = clock_timestamp() + make_interval(secs => ?), updated_at = clock_timestamp() WHERE id = ?",
                [ErrorPolicy::delay($deliveries), $job->id],
            );

            return 'retry_wait';
        }
        $this->close($job->id, 'failed');
        $this->outbox->record('job.failed', ['job_id' => $job->id, 'attempt_id' => $attemptId]);

        return 'failed';
    }

    public function cancelled(object $job, string $attemptId): string
    {
        $this->finish($attemptId, 'cancelled', 'CANCELLED', null);
        $this->close($job->id, 'cancelled');
        $this->outbox->record('job.cancelled', ['job_id' => $job->id, 'attempt_id' => $attemptId]);

        return 'cancelled';
    }

    /**
     * Un artefact d'une tentative perdue n'est jamais publié, même déjà vérifié.
     *
     * @param  list<string>  $except
     */
    public function rejectArtifacts(string $attemptId, array $except = []): void
    {
        DB::table('artifacts')->where('job_attempt_id', $attemptId)->whereIn('state', ['staged', 'ready'])->whereNotIn('id', $except)
            ->update(['state' => 'rejected', 'expires_at' => DB::raw('clock_timestamp()')]);
    }

    private function finish(string $attemptId, string $status, string $code, ?string $detail): void
    {
        DB::update('UPDATE job_attempts SET status = ?, finished_at = clock_timestamp(), error_code = ?, error_detail = ? WHERE id = ?', [$status, $code, $detail, $attemptId]);
        $this->rejectArtifacts($attemptId);
    }

    private function close(string $jobId, string $status): void
    {
        DB::update('UPDATE jobs SET status = ?, completed_at = clock_timestamp(), updated_at = clock_timestamp() WHERE id = ?', [$status, $jobId]);
    }
}
