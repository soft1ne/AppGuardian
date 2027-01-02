<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Agents\Enrollment;
use App\Infrastructure\Crypto\OpaqueToken;
use App\Support\Problem;
use Illuminate\Support\Facades\DB;

/**
 * Fencing (dossier 6.4). Verrouille mission puis tentative et vérifie la preuve complète
 * dans la transaction qui portera la mutation.
 */
final class LeaseGuard
{
    public function __construct(private readonly Enrollment $enrollment) {}

    /** Verrouille et vérifie l'appartenance, sans exiger que le bail soit encore actif. */
    public function lock(LeaseProof $proof): object
    {
        $this->enrollment->assertActive($proof->identity);
        $job = DB::selectOne(
            'SELECT id, type, status, current_attempt_id, lease_generation, attempts_count, max_attempts, max_deliveries, cancellation_requested_at FROM jobs WHERE id = ? AND pool_id = ? FOR UPDATE',
            [$proof->jobId, $proof->identity->poolId],
        ) ?? throw Problem::notFound();
        $attempt = DB::selectOne(
            'SELECT *, (lease_expires_at > clock_timestamp() AND hard_deadline_at > clock_timestamp()) AS live FROM job_attempts WHERE id = ? AND job_id = ? FOR UPDATE',
            [$proof->attemptId, $proof->jobId],
        ) ?? throw Problem::notFound();
        $owner = $attempt->agent_id === $proof->identity->agentId
            && (int) $attempt->generation === $proof->generation
            && hash_equals($attempt->lease_token_hash, OpaqueToken::hash($proof->leaseToken));
        if (! $owner) {
            throw self::lost();
        }
        $attempt->job = $job;

        return $attempt;
    }

    public function assertLive(object $attempt): void
    {
        $job = $attempt->job;
        if ($job->current_attempt_id !== $attempt->id || (int) $job->lease_generation !== (int) $attempt->generation
            || ! in_array($attempt->status, ['leased', 'running'], true) || $job->status !== $attempt->status || ! $attempt->live) {
            throw self::lost();
        }
    }

    public function assertNotCancelled(object $attempt): void
    {
        if ($attempt->job->cancellation_requested_at !== null) {
            throw Problem::conflict('CANCELLATION_REQUESTED', 'Annulation demandée', 'Seul un accusé CANCELLED est accepté.');
        }
    }

    public function assertRunning(object $attempt): void
    {
        if ($attempt->status !== 'running') {
            throw Problem::conflict('ATTEMPT_NOT_STARTED', 'Tentative non démarrée');
        }
    }

    public static function lost(): Problem
    {
        return Problem::conflict('LEASE_LOST', 'Bail de mission perdu', 'Cette tentative ne possède plus le bail actif.');
    }
}
