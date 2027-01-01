<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Applications\Application;
use App\Domain\Inventory\Assessments;
use App\Domain\Inventory\Connection;
use App\Domain\Inventory\ConnectionRegistry;
use App\Domain\Inventory\LinkedResource;
use App\Http\Present;
use App\Infrastructure\Persistence\CursorPage;
use App\Infrastructure\Persistence\Idempotency;
use App\Support\Problem;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/** Connexions GitLab et rattachement des dépôts. */
final class ConnectionController
{
    public function __construct(private readonly ConnectionRegistry $registry, private readonly Idempotency $idempotency, private readonly Assessments $assessments) {}

    public function index(Request $request): JsonResponse
    {
        return CursorPage::respond($request, $this->query(), Present::connection(...));
    }

    public function store(Request $request): JsonResponse
    {
        return $this->idempotency->create($request, function () use ($request): array {
            $body = $request->attributes->get('contract.body');
            $id = $this->registry->declare($body->name, $body->pool_id, $body->type, $body->base_url)->id;

            return [$id, $this->one($id)];
        }, $this->one(...));
    }

    public function show(Request $request): JsonResponse
    {
        return new JsonResponse(['data' => $this->one((string) $request->route('connection'))]);
    }

    public function verify(Request $request): JsonResponse
    {
        return $this->idempotency->create($request, function () use ($request): array {
            $connection = Connection::query()->lockForUpdate()->findOrFail($request->route('connection'));
            $this->registry->verify($connection);

            return [$connection->id, $this->one($connection->id)];
        }, $this->one(...), 202);
    }

    public function resources(Request $request): JsonResponse
    {
        $application = Application::query()->findOrFail($request->route('application'));
        $known = $this->assessments->resources([$application->id])[$application->id];

        return CursorPage::respond($request, $this->linked($application->id), fn (LinkedResource $r) => Present::resource($r, $known[$r->id]));
    }

    public function link(Request $request): JsonResponse
    {
        $application = Application::query()->findOrFail($request->route('application'));
        $present = fn (string $id): array => Present::resource(
            $this->linked($application->id)->where('resources.id', $id)->firstOrFail(), $this->assessments->resources([$application->id])[$application->id][$id],
        );

        return $this->idempotency->create($request, function () use ($request, $application, $present): array {
            if ($application->archived_at !== null) {
                throw Problem::conflict('APPLICATION_ARCHIVED', 'Application archivée');
            }
            $body = $request->attributes->get('contract.body');
            $id = $this->registry->link($application->id, $body->connection_id, $body->project_key, $body->role ?? 'other', $body->default_ref ?? null)->id;

            return [$id, $present($id)];
        }, $present);
    }

    /** @return Builder<LinkedResource> */
    private function linked(string $applicationId): Builder
    {
        return LinkedResource::query()->join('application_resources as a', fn ($j) => $j->on('a.organization_id', 'resources.organization_id')->on('a.resource_id', 'resources.id'))
            ->where('a.application_id', $applicationId)->select('resources.*', 'a.role');
    }

    /** @return array<string, mixed> */
    private function one(string $id): array
    {
        return Present::connection($this->query()->findOrFail($id));
    }

    /** @return Builder<Connection> */
    private function query(): Builder
    {
        return Connection::query()->select('connections.*')
            ->selectRaw('(SELECT status FROM jobs j WHERE j.organization_id = connections.organization_id AND j.id = connections.last_job_id) AS job_status')
            ->selectRaw("(SELECT count(*) FROM agents g WHERE g.organization_id = connections.organization_id AND g.pool_id = connections.pool_id AND g.status = 'active'
                AND g.last_seen_at > clock_timestamp() - make_interval(secs => ?) AND jsonb_exists(g.capabilities, 'connection.' || connections.id)) AS agents_ready", [(int) config('guardian.agents.offline_after')]);
    }
}
