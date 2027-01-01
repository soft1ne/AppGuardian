<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Agents\AgentPool;
use App\Domain\Audit\Audit;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Contracts\Contracts;
use App\Infrastructure\Persistence\CanonicalJson;
use App\Support\Problem;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Crée des missions typées. À appeler dans le contexte du tenant. */
final class JobFactory
{
    public function __construct(
        private readonly TenantContext $context,
        private readonly JobTypeRegistry $types,
        private readonly Contracts $contracts,
        private readonly Audit $audit,
    ) {}

    public function create(string $poolId, string $type, object $parameters, ?string $idempotencyKey = null, int $priority = 0, ?string $applicationId = null, ?string $resourceId = null, ?string $capability = null): string
    {
        $definition = $this->types->get($type) ?? throw Problem::invalid(['type' => ['type de mission non activé']], 'JOB_TYPE_DISABLED');
        $pool = AgentPool::query()->findOrFail($poolId);
        if (! in_array($type, $pool->getAttribute('allowed_job_types'), true)) {
            throw Problem::invalid(['type' => ['type non autorisé sur ce pool']], 'JOB_TYPE_FORBIDDEN');
        }
        $errors = $this->contracts->validateSchema($definition->parametersSchema, $parameters);
        if ($errors !== []) {
            throw Problem::invalid($errors);
        }
        $payload = CanonicalJson::encode($parameters);
        $hash = hash('sha256', CanonicalJson::encode((object) ['type' => $type, 'pool' => $poolId, 'parameters' => $parameters]));
        $id = (string) Str::uuid7();
        $inserted = DB::affectingStatement(
            'INSERT INTO jobs (id, organization_id, pool_id, application_id, type, schema_version, parameters, payload_hash, priority, timeout_seconds, max_attempts, max_deliveries, idempotency_key, resource_id, required_capability, created_by)
             VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (organization_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING',
            [$id, $this->context->id(), $poolId, $applicationId, $type, $definition->schemaVersion, $payload, $hash, $priority,
                $definition->timeoutSeconds, (int) config('guardian.jobs.max_attempts'), (int) config('guardian.jobs.max_deliveries'), $idempotencyKey, $resourceId, $capability, Auth::id()],
        );
        if ($inserted === 0) {
            $existing = DB::selectOne('SELECT id, payload_hash FROM jobs WHERE idempotency_key = ?', [$idempotencyKey]);
            if ($existing?->payload_hash !== $hash) {
                throw Problem::conflict('IDEMPOTENCY_CONFLICT', 'Clé d\'idempotence déjà utilisée avec un autre contenu');
            }

            return $existing->id;
        }
        $this->audit->user('jobs.created', 'job', $id, ['type' => $type, 'pool_id' => $poolId]);

        return $id;
    }
}
