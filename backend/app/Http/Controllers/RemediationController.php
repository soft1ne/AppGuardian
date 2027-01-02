<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Applications\Application;
use App\Domain\Audit\Audit;
use App\Domain\Identity\OrganizationAccess;
use App\Domain\Identity\Permission;
use App\Domain\Remediation\Control;
use App\Domain\Remediation\Followup;
use App\Domain\Remediation\Policy;
use App\Domain\Remediation\PolicyException;
use App\Domain\Remediation\Publication;
use App\Domain\Remediation\Remediation;
use App\Domain\Remediation\Workflow;
use App\Http\PresentRemediation;
use App\Infrastructure\Persistence\CursorPage;
use App\Infrastructure\Persistence\Idempotency;
use App\Infrastructure\Storage\ArtifactStorage;
use App\Support\Problem;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

/** Corrections, politique, exceptions, autorisations de publier et arrêt d'urgence. */
final class RemediationController
{
    public function __construct(
        private readonly Workflow $workflow,
        private readonly Policy $policy,
        private readonly Publication $publication,
        private readonly Control $control,
        private readonly Followup $followup,
        private readonly Idempotency $idempotency,
        private readonly OrganizationAccess $access,
        private readonly Audit $audit,
    ) {}

    public function prepare(Request $request): JsonResponse
    {
        return $this->idempotency->create($request, function () use ($request): array {
            $id = $this->workflow->prepare((string) $request->route('action'), $request->attributes->get('contract.body')->resource_id);

            return [$id, $this->present($id)];
        }, $this->present(...), 202);
    }

    public function index(Request $request): JsonResponse
    {
        $application = Application::query()->findOrFail((string) $request->route('application'));

        return CursorPage::respond($request, self::query()->where('remediations.application_id', $application->id), fn (Remediation $r) => PresentRemediation::summary((object) $r->getAttributes()));
    }

    public function show(Request $request): JsonResponse
    {
        return new JsonResponse(['data' => $this->present((string) $request->route('remediation'))]);
    }

    public function revise(Request $request): JsonResponse
    {
        $id = (string) $request->route('remediation');

        return $this->idempotency->create($request, function () use ($id): array {
            $this->workflow->revise($id);

            return [$id, $this->present($id)];
        }, $this->present(...), 202);
    }

    public function decide(Request $request): JsonResponse
    {
        $id = (string) $request->route('remediation');
        $body = $request->attributes->get('contract.body');
        $this->workflow->decide($id, $body->expected_revision, $body->context_digest, $body->decision, $body->comment ?? null);

        return new JsonResponse(['data' => $this->present($id)]);
    }

    public function publish(Request $request): JsonResponse
    {
        $id = (string) $request->route('remediation');

        return $this->idempotency->create($request, function () use ($request, $id): array {
            $body = $request->attributes->get('contract.body');
            $this->workflow->publish($id, $body->expected_revision, $body->context_digest);

            return [$id, $this->present($id)];
        }, $this->present(...), 202);
    }

    public function cancel(Request $request): JsonResponse
    {
        $id = (string) $request->route('remediation');
        $this->workflow->cancel($id, $request->attributes->get('contract.body')->reason);

        return new JsonResponse(['data' => $this->present($id)]);
    }

    public function patch(Request $request, ArtifactStorage $storage): Response
    {
        $r = $this->find((string) $request->route('remediation'));
        $v = $this->workflow->revision($r);
        $artifact = $this->patchArtifact($r, $v) ?? throw Problem::conflict('PATCH_NOT_AVAILABLE', 'Aucun correctif vérifié à télécharger');
        $content = (string) stream_get_contents($storage->read($artifact->object_key));
        if (! hash_equals($artifact->sha256, hash('sha256', $content))) {
            throw new Problem(503, 'ARTIFACT_CORRUPTED', 'Preuve altérée ou illisible');
        }
        $this->audit->user('remediations.patch_downloaded', 'remediation', $r->id, ['revision' => (int) $r->revision]);
        $name = trim((string) preg_replace('/[^a-z0-9]+/', '-', strtolower("{$r->package}-{$r->to_version}")), '-');

        return new Response($content, 200, ['Content-Type' => 'text/x-diff; charset=UTF-8', 'Content-Disposition' => "attachment; filename=\"appguardian-{$name}.diff\"", 'X-Content-Type-Options' => 'nosniff', 'X-Content-SHA256' => $artifact->sha256, 'Cache-Control' => 'private, no-store']);
    }

    public function policy(): JsonResponse
    {
        $policy = $this->policy->current();

        return new JsonResponse(['data' => PresentRemediation::policy($policy)], 200, ['ETag' => '"'.$policy['version'].'"']);
    }

    public function setPolicy(Request $request): JsonResponse
    {
        $expected = $request->header('If-Match') ?? throw new Problem(428, 'PRECONDITION_REQUIRED', 'En-tête If-Match requis');
        if (preg_match('/^"(\d{1,9})"$/D', $expected, $m) !== 1) {
            throw new Problem(412, 'VERSION_CONFLICT', 'La politique a été modifiée entre-temps');
        }
        $this->policy->publish((int) $m[1], $request->attributes->get('contract.body')->rules);

        return $this->policy();
    }

    public function setting(Request $request): JsonResponse
    {
        return new JsonResponse(['data' => PresentRemediation::setting($this->publication->setting((string) $request->route('resource')))]);
    }

    public function setSetting(Request $request): JsonResponse
    {
        $this->publication->configure((string) $request->route('resource'), $request->attributes->get('contract.body'));

        return $this->setting($request);
    }

    public function exceptions(Request $request): JsonResponse
    {
        return CursorPage::respond($request, self::exceptionQuery(), PresentRemediation::exception(...));
    }

    public function requestException(Request $request): JsonResponse
    {
        $present = fn (string $id): array => PresentRemediation::exception(self::exceptionQuery()->findOrFail($id));

        return $this->idempotency->create($request, function () use ($request, $present): array {
            $id = $this->policy->request($request->attributes->get('contract.body'))->id;

            return [$id, $present($id)];
        }, $present);
    }

    public function decideException(Request $request): JsonResponse
    {
        $id = (string) $request->route('exception');
        $body = $request->attributes->get('contract.body');
        $this->policy->decide($id, $body->decision, $body->comment ?? null);

        return new JsonResponse(['data' => PresentRemediation::exception(self::exceptionQuery()->findOrFail($id))]);
    }

    public function control(): JsonResponse
    {
        return new JsonResponse(['data' => PresentRemediation::control($this->control->state())]);
    }

    public function stop(Request $request): JsonResponse
    {
        $this->control->set(true, $request->attributes->get('contract.body')->reason);

        return $this->control();
    }

    public function resume(Request $request): JsonResponse
    {
        $this->control->set(false, $request->attributes->get('contract.body')->reason);

        return $this->control();
    }

    /** @return Builder<Remediation> */
    public static function query(): Builder
    {
        return Remediation::query()->join('resources as x', fn ($j) => $j->on('x.organization_id', 'remediations.organization_id')->on('x.id', 'remediations.resource_id'))
            ->join('connections as c', fn ($j) => $j->on('c.organization_id', 'x.organization_id')->on('c.id', 'x.connection_id'))
            ->join('applications as a', fn ($j) => $j->on('a.organization_id', 'remediations.organization_id')->on('a.id', 'remediations.application_id'))
            ->select('remediations.*', 'x.display_name as repository', 'c.base_url', 'c.type as connection_type', 'a.name as application_name');
    }

    /** @return Builder<PolicyException> */
    private static function exceptionQuery(): Builder
    {
        return PolicyException::query()->join('users as q', 'q.id', 'policy_exceptions.requested_by')->leftJoin('users as d', 'd.id', 'policy_exceptions.decided_by')
            ->select('policy_exceptions.*')->selectRaw("q.email AS requested_by, d.email AS decided_by, CASE WHEN policy_exceptions.status IN ('requested', 'approved') AND policy_exceptions.expires_at <= clock_timestamp() THEN 'expired' ELSE policy_exceptions.status END AS status");
    }

    private function find(string $id): object
    {
        return (object) self::query()->findOrFail($id)->getAttributes();
    }

    /** @return array<string, mixed> */
    private function present(string $id): array
    {
        $r = $this->find($id);
        $v = $this->workflow->revision($r);
        $approval = $this->workflow->approval($r);
        $obstacles = $v->verdict === null ? [] : $this->publication->obstacles($this->publication->setting($r->resource_id), json_decode($v->repository));
        $patch = $this->patchArtifact($r, $v) !== null;

        return PresentRemediation::detail($r, $v, $approval, DB::select('SELECT number, verdict, base_commit, created_at FROM remediation_revisions WHERE remediation_id = ? ORDER BY number DESC LIMIT 50', [$id]), [
            'obstacles' => $v->verdict === null ? ['not_verified'] : $obstacles,
            'uncertain' => DB::table('external_actions')->where('remediation_id', $id)->where('status', 'uncertain')->exists(),
            'deployment' => $this->followup->state($r),
            'patch' => $patch,
            'actions' => $this->actions($r, $v, $approval, $obstacles === [], $patch),
        ]);
    }

    /** @return list<string> */
    private function actions(object $r, object $v, ?object $approval, bool $publishable, bool $patch): array
    {
        $prepare = $this->access->allows(Permission::PrepareRemediations);
        $running = ! $this->control->state()['stopped'];
        $valid = $approval !== null && $approval->valid && $approval->decision === 'approved';
        $decidable = $this->access->allows(Permission::ApproveRemediations) && ($r->status === 'verified' || ($r->status === 'approved' && ! $valid));
        $alone = $v->created_by === Auth::id() && Workflow::needsSecondPerson($this->policy->current()['rules']['second_person'], json_decode($v->risks ?? '[]'));

        return array_keys(array_filter([
            'approve' => $decidable && ! $alone,
            'reject' => $this->access->allows(Permission::ApproveRemediations) && in_array($r->status, ['verified', 'approved'], true),
            'publish' => $this->access->allows(Permission::PublishRemediations) && $r->status === 'approved' && $valid && $publishable && $running,
            'revise' => $prepare && $running && in_array($r->status, Workflow::REVISABLE, true),
            'cancel' => $prepare && in_array($r->status, Workflow::CANCELLABLE, true),
            'download' => $prepare && $patch,
        ]));
    }

    /** Seul un correctif vérifié se télécharge, et jamais s'il ne correspond plus à la branche ou s'il a été refusé. */
    private function patchArtifact(object $r, object $v): ?object
    {
        return $v->verdict !== 'verified' || in_array($r->status, ['stale', 'rejected', 'cancelled'], true) ? null
            : DB::selectOne("SELECT object_key, sha256 FROM artifacts WHERE id = ? AND state = 'ready' AND kind = 'patch'", [$v->patch_artifact_id]);
    }
}
