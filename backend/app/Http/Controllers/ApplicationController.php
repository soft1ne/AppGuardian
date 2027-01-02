<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Applications\Application;
use App\Domain\Applications\Environment;
use App\Domain\Audit\Audit;
use App\Domain\Deployment\RuntimeEvidence;
use App\Domain\Entitlements\EntitlementGate;
use App\Domain\Entitlements\Limit;
use App\Domain\Inventory\Assessments;
use App\Domain\Tenancy\Zone;
use App\Http\Present;
use App\Infrastructure\Persistence\CursorPage;
use App\Infrastructure\Persistence\Idempotency;
use App\Support\Problem;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

final class ApplicationController
{
    public function __construct(private readonly Audit $audit, private readonly Idempotency $idempotency, private readonly Assessments $assessments, private readonly RuntimeEvidence $evidence, private readonly EntitlementGate $entitlements) {}

    public function index(Request $request): JsonResponse
    {
        $query = Application::query();
        $request->query('archived') === 'true' ? $query->whereNotNull('archived_at') : $query->whereNull('archived_at');
        if (is_string($criticality = $request->query('criticality'))) {
            $query->where('criticality', $criticality);
        }
        if (is_string($q = $request->query('q')) && $q !== '') {
            $pattern = '%'.addcslashes($q, '%_\\').'%';
            $query->where(fn ($w) => $w->where('name', 'ilike', $pattern)->orWhere('slug', 'ilike', $pattern));
        }

        return CursorPage::respond(
            $request, $query, fn (Application $a, array $known) => Present::application($a, Assessments::combine($known[0][$a->id]), $known[1][$a->id]),
            load: fn ($page) => [$this->assessments->resources($page->pluck('id')->all()), $this->evidence->of($page->pluck('id')->all())],
        );
    }

    public function store(Request $request): JsonResponse
    {
        return $this->idempotency->create($request, function () use ($request): array {
            $body = $request->attributes->get('contract.body');
            $this->assertMember($body->owner_user_id ?? null);
            $this->entitlements->room(Limit::Applications, fn (): int => Application::query()->whereNull('archived_at')->count());
            $application = Application::create((array) $body);
            $this->audit->user('applications.created', 'application', $application->id, ['slug' => $body->slug]);

            return [$application->id, $this->present($application->refresh())];
        }, fn (string $id) => $this->present(Application::query()->findOrFail($id)));
    }

    public function show(Request $request): JsonResponse
    {
        return $this->single(Application::query()->findOrFail($request->route('application')));
    }

    public function update(Request $request): JsonResponse
    {
        $expected = $request->header('If-Match') ?? throw new Problem(428, 'PRECONDITION_REQUIRED', 'En-tête If-Match requis');
        $application = Application::query()->lockForUpdate()->findOrFail($request->route('application'));
        if ($expected !== '"'.$application->version.'"') {
            throw new Problem(412, 'VERSION_CONFLICT', 'La ressource a été modifiée entre-temps');
        }
        $this->assertNotArchived($application);
        $body = (array) $request->attributes->get('contract.body');
        $this->assertMember($body['owner_user_id'] ?? null);
        $application->update($body + ['version' => $application->version + 1]);
        $this->audit->user('applications.updated', 'application', $application->id, ['fields' => implode(',', array_keys($body))]);

        return $this->single($application->refresh());
    }

    public function archive(Request $request): JsonResponse
    {
        $application = Application::query()->lockForUpdate()->findOrFail($request->route('application'));
        if ($application->archived_at === null) {
            $application->update(['archived_at' => now(), 'version' => $application->version + 1]);
            $this->audit->user('applications.archived', 'application', $application->id, ['reason' => $request->attributes->get('contract.body')->reason]);
        }

        return $this->single($application->refresh());
    }

    public function environments(Request $request): JsonResponse
    {
        $application = Application::query()->findOrFail($request->route('application'));

        return CursorPage::respond($request, Environment::query()->where('application_id', $application->id), Present::environment(...));
    }

    public function storeEnvironment(Request $request): JsonResponse
    {
        return $this->idempotency->create($request, function () use ($request): array {
            $body = $request->attributes->get('contract.body');
            $application = Application::query()->findOrFail($request->route('application'));
            $this->assertNotArchived($application);
            if (! Zone::query()->whereKey($body->zone_id)->exists()) {
                throw Problem::invalid(['zone_id' => ['zone inconnue']]);
            }
            $environment = Environment::create((array) $body + ['application_id' => $application->id]);
            $this->audit->user('environments.created', 'environment', $environment->id, ['application_id' => $application->id, 'kind' => $body->kind]);

            return [$environment->id, Present::environment($environment->refresh())];
        }, fn (string $id) => Present::environment(Environment::query()->findOrFail($id)));
    }

    /** @return array<string, mixed> */
    private function present(Application $application): array
    {
        return Present::application($application, Assessments::combine($this->assessments->resources([$application->id])[$application->id]), $this->evidence->of([$application->id])[$application->id]);
    }

    private function single(Application $application): JsonResponse
    {
        return new JsonResponse(['data' => $this->present($application)], 200, ['ETag' => '"'.$application->version.'"']);
    }

    private function assertNotArchived(Application $application): void
    {
        if ($application->archived_at !== null) {
            throw Problem::conflict('APPLICATION_ARCHIVED', 'Application archivée');
        }
    }

    private function assertMember(?string $userId): void
    {
        if ($userId !== null && ! DB::table('memberships')->where('user_id', $userId)->exists()) {
            throw Problem::invalid(['owner_user_id' => ['membre inconnu']]);
        }
    }
}
