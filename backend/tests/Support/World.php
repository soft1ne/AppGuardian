<?php

declare(strict_types=1);

namespace Tests\Support;

use App\Domain\Agents\AgentPool;
use App\Domain\Agents\Enrollment;
use App\Domain\Applications\Application;
use App\Domain\Identity\Directory;
use App\Domain\Identity\Role;
use App\Domain\Identity\User;
use App\Domain\Jobs\JobFactory;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\Zone;
use Closure;
use Illuminate\Database\Connection;
use Illuminate\Support\Facades\DB;

/** Fabrique de scénarios SYNTHETIC multi-tenant. */
final class World
{
    public const PASSWORD = 'SYNTHETIC-password-1';

    private const array TYPES = ['diagnostic.ping', 'connection.verify', 'repository.scan', 'sbom.rescan', 'remediation.resolve', 'remediation.verify', 'change.observe'];

    private int $sequence = 0;

    public function tenant(string $slug): Tenant
    {
        $owner = $this->user("owner@{$slug}.example");
        $id = app(Directory::class)->createOrganization($slug, ucfirst($slug), $owner);

        return $this->in($id, function () use ($id, $owner): Tenant {
            $zone = Zone::create(['name' => 'INT', 'network_mode' => 'restricted']);
            $pool = AgentPool::create(['zone_id' => $zone->id, 'name' => 'int-01', 'allowed_job_types' => self::TYPES]);
            $app = Application::create(['slug' => 'portail', 'name' => 'Portail', 'criticality' => 'high']);

            return new Tenant($id, $owner, $zone->id, $pool->id, $app->id);
        });
    }

    public function user(string $email): User
    {
        return app(Directory::class)->createUser($email, self::PASSWORD);
    }

    public function member(Tenant $tenant, Role $role): User
    {
        $user = $this->user($role->value.(++$this->sequence).'@members.example');
        $this->in($tenant->id, fn () => app(Directory::class)->setMembership($user, $role));

        return $user;
    }

    /** @return array{agent_id: string, token: string} */
    public function agent(Tenant $tenant, ?string $poolId = null, string $name = 'agent', array $capabilities = ['diagnostic.ping.v1']): array
    {
        $enrollment = $this->in($tenant->id, fn () => app(Enrollment::class)->issueToken($poolId ?? $tenant->poolId, 600, null));
        $agent = app(Enrollment::class)->enroll($enrollment['token'], $name, 1, 'test', $capabilities);

        return ['agent_id' => $agent['agent_id'], 'token' => $agent['token']];
    }

    public function pool(Tenant $tenant, string $name, int $concurrency = 10): string
    {
        return $this->in($tenant->id, fn () => AgentPool::create([
            'zone_id' => $tenant->zoneId, 'name' => $name, 'allowed_job_types' => self::TYPES, 'max_concurrency' => $concurrency,
        ])->id);
    }

    public function job(Tenant $tenant, ?string $poolId = null, int $priority = 0): string
    {
        return $this->in($tenant->id, fn () => app(JobFactory::class)->create($poolId ?? $tenant->poolId, 'diagnostic.ping', (object) ['nonce' => 'SYNTHETIC_'.bin2hex(random_bytes(12))], priority: $priority));
    }

    /**
     * @template T
     *
     * @param  Closure(): T  $callback
     * @return T
     */
    public function in(string $organizationId, Closure $callback): mixed
    {
        return app(TenantContext::class)->run($organizationId, $callback);
    }

    public static function root(): Connection
    {
        return DB::connection('root');
    }

    /** Horloge simulée : recule les échéances d'une tentative au lieu d'attendre. */
    public static function elapse(string $attemptId, int $seconds): void
    {
        self::root()->update(
            'UPDATE job_attempts SET claimed_at = claimed_at - make_interval(secs => ?), lease_expires_at = lease_expires_at - make_interval(secs => ?), hard_deadline_at = hard_deadline_at - make_interval(secs => ?) WHERE id = ?',
            [$seconds, $seconds, $seconds, $attemptId],
        );
    }

    public static function makeDue(string $jobId): void
    {
        self::root()->update('UPDATE jobs SET available_at = clock_timestamp() WHERE id = ?', [$jobId]);
    }
}
