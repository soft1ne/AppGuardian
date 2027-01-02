<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Agents\AgentIdentity;
use App\Domain\Agents\Enrollment;
use App\Domain\Audit\Audit;
use App\Domain\Entitlements\EntitlementGate;
use App\Domain\Entitlements\Limit;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Crypto\OpaqueToken;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Attribution atomique d'une mission (dossier 6.3). Une transaction courte par essai. */
final class JobClaimer
{
    public function __construct(
        private readonly TenantContext $context,
        private readonly JobTypeRegistry $types,
        private readonly Enrollment $enrollment,
        private readonly Audit $audit,
        private readonly AttemptOutcome $outcome,
        private readonly EntitlementGate $entitlements,
    ) {}

    /**
     * @param  list<string>  $jobTypes
     * @param  list<string>  $capabilities
     * @param  list<int>  $schemaVersions
     * @return array<string, mixed>|null enveloppe de mission
     */
    public function claim(AgentIdentity $identity, array $jobTypes, array $capabilities, array $schemaVersions): ?array
    {
        return $this->context->run($identity->organizationId, function () use ($identity, $jobTypes, $capabilities, $schemaVersions): ?array {
            // Verrou de pool : rend les quotas exacts et sérialise les claims concurrents du pool.
            $pool = DB::selectOne('SELECT enabled, allowed_job_types, max_concurrency FROM agent_pools WHERE id = ? FOR UPDATE', [$identity->poolId]);
            $this->enrollment->assertActive($identity, forUpdate: true);
            $agent = DB::selectOne('SELECT effective_capacity, capabilities FROM agents WHERE id = ?', [$identity->agentId]);
            if ($pool === null || ! $pool->enabled || ! $this->hasCapacity($identity, (int) $agent->effective_capacity, (int) $pool->max_concurrency)) {
                return null;
            }
            // Seules les capacités à la fois enregistrées et annoncées comptent.
            $proven = array_values(array_intersect($capabilities, json_decode($agent->capabilities, true, 8, JSON_THROW_ON_ERROR)));
            $types = $this->types->claimable($jobTypes, json_decode($pool->allowed_job_types, true, 8, JSON_THROW_ON_ERROR), $proven, $schemaVersions);
            if ($types === []) {
                return null;
            }
            if (! $this->entitlements->available(Limit::ConcurrentJobs, fn (): int => DB::table('job_attempts')->whereIn('status', ['leased', 'running'])->count())) {
                return null; // la mission attend : rien n'est perdu
            }
            $job = DB::selectOne(
                "SELECT id, type, schema_version, parameters, timeout_seconds, lease_generation, required_capability FROM jobs
                 WHERE organization_id = ? AND pool_id = ? AND status = 'pending' AND available_at <= clock_timestamp()
                   AND attempts_count < max_attempts AND lease_generation < max_deliveries AND cancellation_requested_at IS NULL
                   AND type = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)))
                   AND (required_capability IS NULL OR required_capability = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb))))
                 ORDER BY priority DESC, available_at, created_at, id
                 FOR UPDATE SKIP LOCKED LIMIT 1",
                [$identity->organizationId, $identity->poolId, json_encode($types, JSON_THROW_ON_ERROR), json_encode($proven, JSON_THROW_ON_ERROR)],
            );

            return $job === null ? null : $this->lease($identity, $job);
        });
    }

    /**
     * La réponse n'a pas atteint l'agent : il ignore le jeton du bail et personne ne peut exécuter la mission.
     * Elle est replanifiée sans attendre l'expiration. Sans effet si la tentative a démarré : l'agent l'avait donc reçue.
     */
    public function undelivered(AgentIdentity $identity, string $jobId, string $attemptId): bool
    {
        return $this->context->run($identity->organizationId, function () use ($identity, $jobId, $attemptId): bool {
            $job = DB::selectOne("SELECT id, status, lease_generation, attempts_count, max_attempts, max_deliveries, cancellation_requested_at FROM jobs WHERE id = ? AND current_attempt_id = ? AND status = 'leased' FOR UPDATE", [$jobId, $attemptId]);
            $attempt = DB::selectOne("SELECT 1 FROM job_attempts WHERE id = ? AND agent_id = ? AND status = 'leased' FOR UPDATE", [$attemptId, $identity->agentId]);
            if ($job === null || $attempt === null) {
                return false;
            }
            $status = $job->cancellation_requested_at !== null
                ? $this->outcome->cancelled($job, $attemptId)
                : $this->outcome->failed($job, $attemptId, 'expired', 'WORKER_LOST', null, true);
            $this->audit->system('jobs.claim_undelivered', 'job', $jobId, ['attempt_id' => $attemptId, 'job_status' => $status]);

            return true;
        });
    }

    private function hasCapacity(AgentIdentity $identity, int $agentCapacity, int $poolCapacity): bool
    {
        $active = DB::selectOne(
            "SELECT count(*) FILTER (WHERE t.agent_id = ?) AS agent, count(*) AS pool
             FROM job_attempts t JOIN jobs j ON j.organization_id = t.organization_id AND j.id = t.job_id
             WHERE t.status IN ('leased', 'running') AND j.pool_id = ?",
            [$identity->agentId, $identity->poolId],
        );

        return $active->agent < $agentCapacity && $active->pool < $poolCapacity;
    }

    /** @return array<string, mixed> */
    private function lease(AgentIdentity $identity, object $job): array
    {
        $attemptId = (string) Str::uuid7();
        $generation = (int) $job->lease_generation + 1;
        $token = OpaqueToken::generate('lse');
        $attempt = DB::selectOne(
            'INSERT INTO job_attempts (id, organization_id, job_id, agent_id, generation, lease_token_hash, claimed_at, hard_deadline_at, lease_expires_at)
             SELECT ?, ?, ?, ?, ?, ?, t.now, t.now + make_interval(secs => ?), t.now + make_interval(secs => LEAST(?::int, ?::int))
             FROM (SELECT clock_timestamp() AS now) t
             RETURNING claimed_at, lease_expires_at, hard_deadline_at',
            [$attemptId, $identity->organizationId, $job->id, $identity->agentId, $generation, $token->hash,
                $job->timeout_seconds, (int) config('guardian.jobs.lease_seconds'), $job->timeout_seconds],
        );
        DB::update(
            "UPDATE jobs SET status = 'leased', current_attempt_id = ?, lease_generation = ?, updated_at = clock_timestamp() WHERE id = ?",
            [$attemptId, $generation, $job->id],
        );
        $this->audit->agent($identity->agentId, 'jobs.claimed', 'job', $job->id, ['attempt_id' => $attemptId, 'generation' => $generation]);

        return [
            'protocol_version' => Enrollment::PROTOCOL_VERSION,
            'schema_version' => (int) $job->schema_version,
            'job_id' => $job->id,
            'attempt_id' => $attemptId,
            'generation' => $generation,
            'type' => $job->type,
            'lease_token' => $token->plain,
            'lease_expires_at' => $attempt->lease_expires_at,
            'hard_deadline_at' => $attempt->hard_deadline_at,
            'server_time' => $attempt->claimed_at,
            'required_capabilities' => array_values(array_filter([...$this->types->get($job->type)->capabilities ?? [], $job->required_capability])),
            'parameters' => json_decode($job->parameters, false, 64, JSON_THROW_ON_ERROR),
            'limits' => config('guardian.jobs.limits'),
        ];
    }
}
