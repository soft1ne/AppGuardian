<?php

declare(strict_types=1);

namespace App\Http;

use App\Domain\Agents\Agent;
use App\Domain\Agents\AgentPool;
use App\Domain\Applications\Application;
use App\Domain\Applications\Environment;
use App\Domain\Audit\AuditLog;
use App\Domain\Inventory\Assessments;
use App\Domain\Inventory\Component;
use App\Domain\Inventory\Connection;
use App\Domain\Inventory\Finding;
use App\Domain\Inventory\FindingObservation;
use App\Domain\Inventory\LinkedResource;
use App\Domain\Inventory\Scan;
use App\Domain\Inventory\Snapshot;
use App\Domain\Jobs\Job;
use App\Domain\Jobs\JobAttempt;
use App\Domain\Tenancy\Zone;
use Carbon\CarbonImmutable;
use DateTimeInterface;
use Illuminate\Database\Eloquent\Model;

/**
 * Représentations publiques, champ par champ : une nouvelle colonne n'est jamais exposée par accident.
 *
 * @phpstan-import-type Assessment from Assessments
 */
final class Present
{
    public static function time(DateTimeInterface|string|null $value): ?string
    {
        return $value === null ? null : CarbonImmutable::parse($value)->utc()->format('Y-m-d\TH:i:s.u\Z');
    }

    /**
     * @param  Assessment  $source
     * @param  array{build: string, runtime: string}  $evidence
     * @return array<string, mixed>
     */
    public static function application(Application $m, array $source, array $evidence): array
    {
        return self::pick($m, ['id', 'slug', 'name', 'criticality', 'exposure', 'owner_user_id', 'version'], ['archived_at', 'created_at', 'updated_at'])
            // Trois preuves séparées (invariant 10). Aucune n'est déduite d'une autre.
            + ['source' => self::assessment($source), 'build' => $evidence['build'], 'runtime' => $evidence['runtime'], 'compliance' => 'not_evaluated'];
    }

    /**
     * @param  Assessment  $a
     * @return array<string, mixed>
     */
    public static function assessment(array $a): array
    {
        return ['observed_at' => self::time($a['observed_at']), 'knowledge_updated_at' => self::time($a['knowledge_updated_at'])] + $a;
    }

    /** @return array<string, mixed> */
    public static function connection(Connection $m): array
    {
        return self::pick($m, ['id', 'name', 'type', 'zone_id', 'pool_id', 'base_url', 'status', 'error_code', 'agents_ready', 'job_status'], ['last_verified_at', 'created_at'])
            + ['job_id' => $m->getAttribute('last_job_id'), 'verification' => self::json($m, 'verification')];
    }

    /**
     * @param  Assessment  $assessment
     * @return array<string, mixed>
     */
    public static function resource(LinkedResource $m, array $assessment): array
    {
        return self::pick($m, ['id', 'connection_id', 'type', 'display_name', 'role', 'default_ref'], ['created_at'])
            + ['project_key' => $m->getAttribute('external_key'), 'assessment' => self::assessment($assessment)];
    }

    /** @return array<string, mixed> */
    public static function scan(Scan $m): array
    {
        return self::pick($m, ['id', 'application_id', 'resource_id', 'resource_name', 'job_id', 'job_status', 'requested_ref', 'profile', 'status', 'completeness', 'error_code', 'snapshot_id', 'commit'], ['created_at'])
            + ['compliance' => 'not_evaluated', 'observed_at' => self::time($m->getAttribute('started_at'))];
    }

    /** @return array<string, mixed> */
    public static function snapshot(Snapshot $m): array
    {
        return self::pick($m, ['id', 'resource_id', 'resource_name', 'scope', 'immutable_ref', 'components', 'sbom_artifact_id'], ['captured_at', 'created_at']);
    }

    /** @return array<string, mixed> */
    public static function component(Component $m): array
    {
        return self::pick($m, ['id', 'type', 'ecosystem', 'name', 'version', 'purl', 'open_findings'], []) + ['locations' => self::json($m, 'locations') ?? []];
    }

    /** @return array<string, mixed> */
    public static function finding(Finding $m): array
    {
        return self::pick($m, ['id', 'application_id', 'application_name', 'resource_id', 'resource_name', 'source_ref', 'class', 'rule_id', 'title', 'severity', 'status', 'location', 'line'], ['first_seen_at', 'last_seen_at', 'resolved_at']) + [
            'aliases' => self::json($m, 'aliases') ?? [], 'fixed_versions' => self::json($m, 'fixed_versions'),
            'component' => $m->getAttribute('component_id') === null ? null : [
                'ecosystem' => $m->getAttribute('ecosystem'), 'name' => $m->getAttribute('component_name'), 'version' => $m->getAttribute('component_version'), 'purl' => $m->getAttribute('purl'),
            ],
            'last_state' => $m->getAttribute('latest_state'), 'last_reason' => $m->getAttribute('latest_reason'), 'knowledge_updated_at' => self::time($m->getAttribute('latest_knowledge_at')),
        ];
    }

    /** @return array<string, mixed> */
    public static function observation(FindingObservation $m): array
    {
        return self::pick($m, ['id', 'scan_id', 'commit', 'scanner', 'scanner_version', 'state', 'reason', 'severity'], ['observed_at'])
            + ['origin' => $m->getAttribute('scan_id') === null ? 'recalculation' : 'scan', 'fixed_versions' => self::json($m, 'fixed_versions'), 'knowledge_updated_at' => self::time($m->getAttribute('knowledge_at'))];
    }

    private static function json(Model $m, string $field): mixed
    {
        $value = $m->getRawOriginal($field);

        return $value === null ? null : json_decode((string) $value, false, 32, JSON_THROW_ON_ERROR);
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
        return self::pick($m, ['id', 'pool_id', 'application_id', 'type', 'status', 'priority', 'attempts_count', 'max_attempts', 'lease_generation', 'max_deliveries', 'timeout_seconds'], ['available_at', 'cancellation_requested_at', 'completed_at', 'created_at']);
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
