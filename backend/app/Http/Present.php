<?php

declare(strict_types=1);

namespace App\Http;

use App\Domain\Agents\Agent;
use App\Domain\Agents\AgentPool;
use App\Domain\Applications\Application;
use App\Domain\Applications\Environment;
use App\Domain\Audit\AuditLog;
use App\Domain\Jobs\Job;
use App\Domain\Jobs\JobAttempt;
use App\Domain\Tenancy\Zone;
use Carbon\CarbonImmutable;
use DateTimeInterface;
use Illuminate\Database\Eloquent\Model;

/** Représentations publiques, champ par champ : une nouvelle colonne n'est jamais exposée par accident. */
final class Present
{
    public static function time(DateTimeInterface|string|null $value): ?string
    {
        return $value === null ? null : CarbonImmutable::parse($value)->utc()->format('Y-m-d\TH:i:s.u\Z');
    }

    /** @return array<string, mixed> */
    public static function application(Application $m): array
    {
        return self::pick($m, ['id', 'slug', 'name', 'criticality', 'exposure', 'owner_user_id', 'version'], ['archived_at', 'created_at', 'updated_at']);
    }

    /** @return array<string, mixed> */
    public static function environment(Environment $m): array
    {
        return self::pick($m, ['id', 'application_id', 'zone_id', 'slug', 'kind'], ['created_at']);
    }

    /** @return array<string, mixed> */
    public static function zone(Zone $m): array
    {
        return self::pick($m, ['id', 'name', 'trust_level', 'network_mode'], ['created_at']);
    }

    /** @return array<string, mixed> */
    public static function pool(AgentPool $m): array
    {
        return self::pick($m, ['id', 'zone_id', 'name', 'enabled', 'allowed_job_types', 'max_concurrency'], ['created_at']);
    }

    /** @return array<string, mixed> */
    public static function agent(Agent $m): array
    {
        return self::pick($m, ['id', 'pool_id', 'name', 'status', 'connectivity', 'version', 'protocol_version', 'capabilities', 'effective_capacity'], ['last_seen_at', 'revoked_at', 'created_at']);
    }

    /** @return array<string, mixed> */
    public static function job(Job $m): array
    {
        return self::pick($m, ['id', 'pool_id', 'application_id', 'type', 'status', 'priority', 'attempts_count', 'max_attempts', 'lease_generation', 'timeout_seconds'], ['available_at', 'cancellation_requested_at', 'completed_at', 'created_at']);
    }

    /** @return array<string, mixed> */
    public static function attempt(JobAttempt $m): array
    {
        return self::pick($m, ['id', 'agent_id', 'agent_name', 'generation', 'status', 'phase', 'progress', 'error_code', 'error_detail'], ['claimed_at', 'started_at', 'last_heartbeat_at', 'lease_expires_at', 'hard_deadline_at', 'finished_at']);
    }

    /** @return array<string, mixed> */
    public static function audit(AuditLog $m): array
    {
        return self::pick($m, ['id', 'actor_type', 'actor_id', 'action', 'resource_type', 'resource_id', 'outcome', 'request_id'], ['occurred_at'])
            + ['metadata' => (object) json_decode((string) $m->getRawOriginal('metadata'), true)];
    }

    /**
     * @param  list<string>  $fields
     * @param  list<string>  $times
     * @return array<string, mixed>
     */
    private static function pick(Model $m, array $fields, array $times): array
    {
        $out = [];
        foreach ($fields as $field) {
            $out[$field] = $m->getAttribute($field);
        }
        foreach ($times as $field) {
            $out[$field] = self::time($m->getAttribute($field));
        }

        return $out;
    }
}
