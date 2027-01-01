<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Audit\Audit;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Contracts\Contracts;
use App\Infrastructure\Crypto\Redactor;
use App\Infrastructure\Persistence\CanonicalJson;
use App\Infrastructure\Persistence\Outbox;
use App\Support\Problem;
use Illuminate\Support\Facades\DB;

/** Opérations d'une tentative : start, heartbeat, complete, fail. */
final class AttemptProtocol
{
    public function __construct(
        private readonly TenantContext $context,
        private readonly LeaseGuard $guard,
        private readonly JobTypeRegistry $types,
        private readonly Contracts $contracts,
        private readonly AttemptOutcome $outcome,
        private readonly Outbox $outbox,
        private readonly Audit $audit,
    ) {}

    /** @return array<string, mixed> */
    public function start(LeaseProof $proof): array
    {
        return $this->context->run($proof->identity->organizationId, function () use ($proof): array {
            $attempt = $this->guard->lock($proof);
            $this->guard->assertLive($attempt);
            $this->guard->assertNotCancelled($attempt);
            if ($attempt->status === 'leased') {
                DB::update("UPDATE job_attempts SET status = 'running', started_at = clock_timestamp() WHERE id = ?", [$attempt->id]);
                // Une exécution ne compte qu'à partir d'ici (ADR-030) : l'agent a bien reçu la mission.
                DB::update("UPDATE jobs SET status = 'running', attempts_count = LEAST(attempts_count + 1, max_attempts), updated_at = clock_timestamp() WHERE id = ?", [$attempt->job_id]);
            }

            return $this->leaseState($attempt->id);
        });
    }

    /** @return array<string, mixed> */
    public function heartbeat(LeaseProof $proof, ?string $phase, ?int $progress): array
    {
        return $this->context->run($proof->identity->organizationId, function () use ($proof, $phase, $progress): array {
            $attempt = $this->guard->lock($proof);
            $this->guard->assertLive($attempt);
            // Après une demande d'annulation, le bail court jusqu'à son terme sans être prolongé.
            $extend = $attempt->job->cancellation_requested_at === null ? (int) config('guardian.jobs.lease_seconds') : 0;
            DB::update(
                'UPDATE job_attempts SET last_heartbeat_at = clock_timestamp(), phase = COALESCE(?, phase), progress = COALESCE(?, progress),
                 lease_expires_at = GREATEST(lease_expires_at, LEAST(clock_timestamp() + make_interval(secs => ?), hard_deadline_at)) WHERE id = ?',
                [$phase, $progress, $extend, $attempt->id],
            );

            return $this->leaseState($attempt->id);
        });
    }

    /**
     * @param  list<string>  $artifactIds
     * @return array<string, mixed> reçu
     */
    public function complete(LeaseProof $proof, object $result, array $artifactIds): array
    {
        sort($artifactIds);
        $json = CanonicalJson::encode($result);
        $hash = hash('sha256', CanonicalJson::encode((object) ['result' => $result, 'artifact_ids' => $artifactIds]));

        return $this->context->run($proof->identity->organizationId, function () use ($proof, $result, $json, $hash, $artifactIds): array {
            $attempt = $this->guard->lock($proof);
            if ($attempt->status === 'succeeded') {
                // Répétition : même contenu, même reçu, même si le bail a expiré depuis.
                return hash_equals($attempt->result_hash, $hash) ? $this->receipt($attempt->id)
                    : throw Problem::conflict('RESULT_CONFLICT', 'Un résultat différent a déjà été accepté');
            }
            $this->guard->assertLive($attempt);
            $this->guard->assertNotCancelled($attempt);
            $this->guard->assertRunning($attempt);
            $type = $this->types->get($attempt->job->type) ?? throw Problem::conflict('JOB_TYPE_DISABLED', 'Type de mission désactivé');
            $errors = $this->contracts->validateSchema($type->resultSchema, $result);
            if ($errors !== []) {
                throw Problem::invalid($errors, 'RESULT_INVALID');
            }
            if (strlen($json) > 1048576) {
                throw new Problem(413, 'PAYLOAD_TOO_LARGE', 'Résultat trop volumineux', 'Les contenus volumineux passent par des artefacts.');
            }
            $this->publishArtifacts($attempt->id, $artifactIds);
            DB::update(
                "UPDATE job_attempts SET status = 'succeeded', finished_at = clock_timestamp(), result = ?::jsonb, result_hash = ?, progress = 100 WHERE id = ?",
                [$json, $hash, $attempt->id],
            );
            DB::update("UPDATE jobs SET status = 'succeeded', completed_at = clock_timestamp(), updated_at = clock_timestamp() WHERE id = ?", [$attempt->job_id]);
            $this->outbox->record('job.succeeded', ['job_id' => $attempt->job_id, 'attempt_id' => $attempt->id]);
            $this->audit->agent($proof->identity->agentId, 'jobs.completed', 'job', $attempt->job_id, ['attempt_id' => $attempt->id, 'generation' => $proof->generation]);

            return $this->receipt($attempt->id);
        });
    }

    /** @return array{job_status: string, attempt_status: string} */
    public function fail(LeaseProof $proof, string $code, bool $retryable, ?string $detail): array
    {
        return $this->context->run($proof->identity->organizationId, function () use ($proof, $code, $retryable, $detail): array {
            $attempt = $this->guard->lock($proof);
            if (in_array($attempt->status, ['failed', 'cancelled'], true) && $attempt->error_code === $code) {
                return ['job_status' => $attempt->job->status, 'attempt_status' => $attempt->status];
            }
            $this->guard->assertLive($attempt);
            if ($code === 'CANCELLED') {
                if ($attempt->job->cancellation_requested_at === null) {
                    throw Problem::conflict('CANCELLATION_NOT_REQUESTED', 'Aucune annulation demandée');
                }
                $status = $this->outcome->cancelled($attempt->job, $attempt->id);

                return ['job_status' => $status, 'attempt_status' => 'cancelled'];
            }
            $this->guard->assertNotCancelled($attempt);
            $status = $this->outcome->failed($attempt->job, $attempt->id, 'failed', $code, $detail === null ? null : Redactor::clean($detail), $retryable && ErrorPolicy::isRetryable($code));
            $this->audit->agent($proof->identity->agentId, 'jobs.attempt_failed', 'job', $attempt->job_id, ['attempt_id' => $attempt->id, 'error_code' => $code, 'job_status' => $status]);

            return ['job_status' => $status, 'attempt_status' => 'failed'];
        });
    }

    /** @param list<string> $ids */
    private function publishArtifacts(string $attemptId, array $ids): void
    {
        $ready = DB::table('artifacts')->where('job_attempt_id', $attemptId)->where('state', 'ready')->pluck('id')->all();
        if (array_diff($ids, $ready) !== []) {
            throw Problem::invalid(['artifact_ids' => ['artefact inconnu, non vérifié ou étranger à la tentative']], 'ARTIFACT_INVALID');
        }
        $this->outcome->rejectArtifacts($attemptId, except: $ids);
    }

    /** @return array<string, mixed> */
    private function leaseState(string $attemptId): array
    {
        $row = DB::selectOne(
            'SELECT clock_timestamp() AS server_time, t.lease_expires_at, t.hard_deadline_at, (j.cancellation_requested_at IS NOT NULL) AS cancel_requested
             FROM job_attempts t JOIN jobs j ON j.organization_id = t.organization_id AND j.id = t.job_id WHERE t.id = ?', [$attemptId]);

        return (array) $row;
    }

    /** @return array<string, mixed> */
    private function receipt(string $attemptId): array
    {
        $row = DB::selectOne('SELECT job_id, id, generation, result_hash, finished_at FROM job_attempts WHERE id = ?', [$attemptId]);

        return [
            'job_id' => $row->job_id, 'attempt_id' => $row->id, 'generation' => (int) $row->generation,
            'job_status' => 'succeeded', 'result_hash' => $row->result_hash, 'completed_at' => $row->finished_at,
        ];
    }
}
