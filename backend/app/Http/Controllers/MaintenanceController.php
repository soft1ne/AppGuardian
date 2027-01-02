<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Applications\Application;
use App\Domain\Ci\EvidenceImport;
use App\Domain\Deployment\Deployment;
use App\Domain\Deployment\DeploymentRegistry;
use App\Domain\Deployment\Exposure;
use App\Domain\Deployment\InService;
use App\Domain\Evaluation\SnapshotStates;
use App\Domain\Maintenance\PlanReader;
use App\Domain\Maintenance\Refresh;
use App\Domain\Remediation\Sources;
use App\Http\PresentMaintenance;
use App\Http\PresentRemediation;
use App\Infrastructure\Persistence\CursorPage;
use App\Infrastructure\Persistence\Idempotency;
use App\Support\Problem;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

/** Plan de maintenance d'une application, versions déployées, expositions et SBOM reçues. */
final class MaintenanceController
{
    public function __construct(private readonly Idempotency $idempotency, private readonly InService $inService) {}

    public function plan(Request $request, PlanReader $reader): JsonResponse
    {
        $application = $this->application($request);

        return new JsonResponse(['data' => PresentMaintenance::plan($application->id, $reader->read($application->id))]);
    }

    public function action(Request $request, PlanReader $reader): JsonResponse
    {
        $action = DB::selectOne('SELECT m.*, a.name AS application_name FROM maintenance_actions m JOIN applications a ON a.organization_id = m.organization_id AND a.id = m.application_id WHERE m.id = ?', [$request->route('action')]) ?? throw Problem::notFound();
        [$problems, $truncated] = $action->status === 'open' ? $reader->problems($action) : [[], false];

        return new JsonResponse(['data' => PresentMaintenance::action($action) + [
            'application_id' => $action->application_id, 'application_name' => $action->application_name, 'problems' => $problems, 'problems_truncated' => $truncated,
            'repositories' => $this->repositories($action),
        ]]);
    }

    /** @return list<array<string, mixed>> dépôts corrigeables, avec la dernière correction de chacun */
    private function repositories(object $action): array
    {
        $latest = [];
        foreach (RemediationController::query()->where('remediations.action_id', $action->id)->orderBy('remediations.created_at')->get() as $r) {
            $latest[$r->getAttribute('resource_id')] = (object) $r->getAttributes();
        }
        $out = [];
        foreach (Sources::of($action) as $s) {
            $out[$s->resource_id] = $s->name;
        }
        foreach ($latest as $id => $r) { // une action terminée garde la trace de ce qui l'a corrigée
            $out[$id] ??= $r->repository;
        }

        return array_map(fn (string $id) => ['resource_id' => $id, 'name' => $out[$id], 'remediation' => isset($latest[$id]) ? PresentRemediation::summary($latest[$id]) : null], array_keys($out));
    }

    public function deployments(Request $request): JsonResponse
    {
        $application = $this->application($request);

        return CursorPage::respond($request, self::deploymentQuery()->where('deployments.application_id', $application->id), fn (Deployment $d, array $context) => PresentMaintenance::deployment($d, ...$context),
            'deployed_at', load: fn (Collection $page) => $this->context($application->id, $page->pluck('id')->all()));
    }

    public function declare(Request $request, DeploymentRegistry $registry, Refresh $refresh): JsonResponse
    {
        $application = $this->application($request);
        $present = fn (string $id): array => $this->deployment($application->id, $id);

        return $this->idempotency->create($request, function () use ($request, $registry, $refresh, $application, $present): array {
            $body = $request->attributes->get('contract.body');
            $id = $registry->record($application, $body->environment_id, $body->resources, $body->version ?? null, $body->deployed_at ?? null, null);
            // La personne qui vient de déclarer doit voir tout de suite ce que cela change.
            $refresh->run($application->id);

            return [$id, $present($id)];
        }, $present);
    }

    public function exposures(Request $request): JsonResponse
    {
        $query = Exposure::query()->where('exposures.application_id', $this->application($request)->id)
            ->join('environments as n', fn ($j) => $j->on('n.organization_id', 'exposures.organization_id')->on('n.id', 'exposures.environment_id'))
            ->join('vulnerabilities as v', fn ($j) => $j->on('v.organization_id', 'exposures.organization_id')->on('v.id', 'exposures.vulnerability_id'))
            ->select('exposures.*', 'n.slug as environment_slug', 'n.kind as environment_kind', 'v.advisory_id as advisory', 'v.title');
        foreach (['environment_id', 'status'] as $filter) {
            if (is_string($value = $request->query($filter))) {
                $query->where("exposures.{$filter}", $value);
            }
        }
        if (is_string($q = $request->query('q')) && $q !== '' && ! str_contains($q, "\0")) {
            $pattern = '%'.addcslashes($q, '%_\\').'%';
            $query->where(fn (Builder $w) => $w->where('v.advisory_id', 'ilike', $pattern)->orWhere('exposures.package', 'ilike', $pattern)->orWhere('exposures.component', 'ilike', $pattern));
        }

        return CursorPage::respond($request, $query, PresentMaintenance::exposure(...), 'severity_rank', 'smallint');
    }

    public function imports(Request $request, SnapshotStates $states): JsonResponse
    {
        $query = self::importQuery()->where('evidence_imports.application_id', $this->application($request)->id);

        return CursorPage::respond($request, $query, fn (EvidenceImport $i, array $known) => PresentMaintenance::import($i, $known[$i->getAttribute('snapshot_id')] ?? null), 'received_at',
            load: fn (Collection $page) => $states->of($page->pluck('snapshot_id')->filter()->all()));
    }

    /** @return Builder<EvidenceImport> */
    public static function importQuery(): Builder
    {
        return EvidenceImport::query()->where('evidence_imports.status', '<>', 'receiving')
            ->join('resources as r', fn ($j) => $j->on('r.organization_id', 'evidence_imports.organization_id')->on('r.id', 'evidence_imports.resource_id'))->select('evidence_imports.*', 'r.display_name as image');
    }

    /** @return array<string, mixed> */
    public function deployment(string $applicationId, string $id): array
    {
        return PresentMaintenance::deployment(self::deploymentQuery()->findOrFail($id), ...$this->context($applicationId, [$id]));
    }

    /** @return Builder<Deployment> */
    private static function deploymentQuery(): Builder
    {
        return Deployment::query()->join('environments as n', fn ($j) => $j->on('n.organization_id', 'deployments.organization_id')->on('n.id', 'deployments.environment_id'))
            ->leftJoin('users as u', 'u.id', 'deployments.user_id')
            ->leftJoin('machine_tokens as m', fn ($j) => $j->on('m.organization_id', 'deployments.organization_id')->on('m.id', 'deployments.machine_token_id'))
            ->select('deployments.*', 'n.slug as environment_slug')->selectRaw('COALESCE(m.name, u.email) AS author');
    }

    /**
     * @param  list<string>  $ids
     * @return array{array<string, list<object>>, array<string, true>} éléments de chaque déploiement, et ceux encore en service
     */
    private function context(string $applicationId, array $ids): array
    {
        $resources = $current = [];
        foreach (DB::table('deployment_resources')->whereIn('deployment_id', $ids)->orderBy('component')->get() as $r) {
            $resources[$r->deployment_id][] = $r;
        }
        foreach ($this->inService->of($applicationId) as $place) {
            foreach ($place['services'] as $service) {
                $current["{$service['deployment_id']}:{$service['component']}"] = true;
            }
        }

        return [$resources, $current];
    }

    private function application(Request $request): Application
    {
        return Application::query()->findOrFail((string) $request->route('application'));
    }
}
