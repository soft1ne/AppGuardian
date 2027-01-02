<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Agents\Agent;
use App\Domain\Agents\AgentPool;
use App\Domain\Agents\Enrollment;
use App\Domain\Applications\Application;
use App\Domain\Applications\Environment;
use App\Domain\Audit\Audit;
use App\Domain\Audit\AuditLog;
use App\Domain\Inventory\Assessments;
use App\Domain\Jobs\JobTypeRegistry;
use App\Domain\Storage\StorageQuota;
use App\Domain\Tenancy\Zone;
use App\Http\Present;
use App\Infrastructure\Persistence\CursorPage;
use App\Infrastructure\Persistence\Idempotency;
use App\Support\Problem;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\DB;

/** Zones, pools, agents, synthèse et audit d'une organisation. */
final class InfrastructureController
{
    public function __construct(
        private readonly Audit $audit,
        private readonly Idempotency $idempotency,
        private readonly Enrollment $enrollment,
    ) {}

    public function overview(Assessments $assessments, StorageQuota $storage): JsonResponse
    {
        $open = DB::table('findings')->where('status', 'open')->selectRaw('class, severity, count(*) AS total')->groupBy('class', 'severity')->get();
        $agents = Agent::withConnectivity()->get()->countBy(fn (Agent $a) => $a->getAttribute('status') === 'revoked' ? 'revoked' : ($a->getAttribute('connectivity') === 'online' ? 'online' : 'offline'));

        return new JsonResponse(['data' => [
            'applications' => Application::query()->whereNull('archived_at')->count(),
            'environments' => Environment::query()->count(),
            'agents' => ['online' => $agents['online'] ?? 0, 'offline' => $agents['offline'] ?? 0, 'revoked' => $agents['revoked'] ?? 0],
            'jobs' => (object) DB::table('jobs')->selectRaw('status, count(*) AS total')->groupBy('status')->pluck('total', 'status')->all(),
            // Aucune politique avant la phase 6 : des analyses complètes ne valent pas conformité.
            'compliance' => 'not_evaluated',
            'sources' => (object) $assessments->summary(),
            'findings' => ['cve' => (object) $open->where('class', 'cve')->pluck('total', 'severity')->all(), 'secret' => (int) $open->where('class', 'secret')->sum('total')],
            'storage' => $storage->usage(),
        ]]);
    }

    public function zones(Request $request): JsonResponse
    {
        return CursorPage::respond($request, Zone::query(), Present::zone(...));
    }

    public function storeZone(Request $request): JsonResponse
    {
        return $this->idempotency->create($request, function () use ($request): array {
            $zone = Zone::create((array) $request->attributes->get('contract.body'));
            $this->audit->user('zones.created', 'zone', $zone->id);

            return [$zone->id, Present::zone($zone->refresh())];
        }, fn (string $id) => Present::zone(Zone::query()->findOrFail($id)));
    }

    public function pools(Request $request): JsonResponse
    {
        $query = AgentPool::query();
        if (is_string($zone = $request->query('zone_id'))) {
            $query->where('zone_id', $zone);
        }

        return CursorPage::respond($request, $query, Present::pool(...));
    }

    public function storePool(Request $request, JobTypeRegistry $types): JsonResponse
    {
        return $this->idempotency->create($request, function () use ($request, $types): array {
            $body = $request->attributes->get('contract.body');
            if (! Zone::query()->whereKey($body->zone_id)->exists()) {
                throw Problem::invalid(['zone_id' => ['zone inconnue']]);
            }
            self::assertAssignable($body->allowed_job_types, $types);
            $pool = AgentPool::create((array) $body);
            $this->audit->user('pools.created', 'agent_pool', $pool->id, ['zone_id' => $body->zone_id]);

            return [$pool->id, Present::pool($pool->refresh())];
        }, fn (string $id) => Present::pool(AgentPool::query()->findOrFail($id)));
    }

    /** Seuls les types de mission se modifient : autoriser un nouveau traitement sur une zone est une décision explicite. */
    public function updatePool(Request $request, JobTypeRegistry $types): JsonResponse
    {
        $pool = AgentPool::query()->lockForUpdate()->findOrFail($request->route('pool'));
        $wanted = $request->attributes->get('contract.body')->allowed_job_types;
        self::assertAssignable($wanted, $types);
        $pool->update(['allowed_job_types' => $wanted]);
        $this->audit->user('pools.updated', 'agent_pool', $pool->id, ['allowed_job_types' => implode(',', $wanted)]);

        return new JsonResponse(['data' => Present::pool($pool->refresh())]);
    }

    /** @param list<string> $wanted */
    private static function assertAssignable(array $wanted, JobTypeRegistry $types): void
    {
        if (in_array(JobTypeRegistry::PUBLISH, $wanted, true) && count($wanted) > 1) {
            throw Problem::invalid(['allowed_job_types' => ['la publication demande un pool réservé, sans autre type de mission']]);
        }
        foreach ($wanted as $type) {
            if (! $types->isAssignable($type)) {
                throw Problem::invalid(['allowed_job_types' => ["type non autorisé sur cette installation : {$type}"]]);
            }
        }
    }

    public function storeEnrollmentToken(Request $request): JsonResponse
    {
        return $this->idempotency->create($request, function () use ($request): array {
            $body = $request->attributes->get('contract.body');
            $token = $this->enrollment->issueToken((string) $request->route('pool'), $body->expires_in ?? 600, $body->name_hint ?? null);

            return [$token['id'], ['expires_at' => Present::time($token['expires_at'])] + $token];
        }, function (string $id): array {
            // Le jeton en clair n'existe plus : un rejeu ne le révèle jamais.
            $row = DB::table('enrollment_tokens')->where('id', $id)->first(['id', 'pool_id', 'name_hint', 'expires_at']) ?? throw Problem::notFound();

            return ['token' => null, 'expires_at' => Present::time($row->expires_at)] + (array) $row;
        });
    }

    public function agents(Request $request): JsonResponse
    {
        $query = Agent::withConnectivity();
        foreach (['pool_id', 'status'] as $filter) {
            if (is_string($value = $request->query($filter))) {
                $query->where($filter, $value);
            }
        }

        return CursorPage::respond($request, $query, Present::agent(...));
    }

    public function revokeEnrollmentToken(Request $request): Response
    {
        $this->enrollment->revokeToken((string) $request->route('enrollment_token'), $request->attributes->get('contract.body')->reason);

        return new Response(status: 204);
    }

    public function revokeAgent(Request $request): Response
    {
        $this->enrollment->revoke((string) $request->route('agent'), $request->attributes->get('contract.body')->reason);

        return new Response(status: 204);
    }

    public function auditEvents(Request $request): JsonResponse
    {
        $query = AuditLog::query();
        if (is_string($action = $request->query('action'))) {
            $query->where('action', $action);
        }
        foreach (['from' => '>=', 'to' => '<'] as $name => $operator) {
            if (is_string($value = $request->query($name))) {
                $query->where('occurred_at', $operator, $value);
            }
        }

        return CursorPage::respond($request, $query, Present::audit(...), 'occurred_at');
    }
}
