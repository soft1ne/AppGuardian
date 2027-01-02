<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Applications\Application;
use App\Domain\Applications\Environment;
use App\Domain\Ci\MachineIdentity;
use App\Domain\Ci\MachineToken;
use App\Domain\Ci\MachineTokens;
use App\Domain\Ci\SbomImport;
use App\Domain\Deployment\DeploymentRegistry;
use App\Domain\Evaluation\SnapshotStates;
use App\Domain\Tenancy\TenantContext;
use App\Http\PresentMaintenance;
use App\Infrastructure\Persistence\CursorPage;
use App\Infrastructure\Persistence\Idempotency;
use App\Support\Problem;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

/** Jetons de CI, et les deux seules choses qu'une CI peut faire : remettre une SBOM, annoncer un déploiement (ADR-034). */
final class CiController
{
    public function __construct(private readonly TenantContext $context, private readonly MachineTokens $tokens, private readonly Idempotency $idempotency) {}

    public function tokens(Request $request): JsonResponse
    {
        return CursorPage::respond($request, self::query(), fn (MachineToken $t) => PresentMaintenance::token($t));
    }

    public function storeToken(Request $request): JsonResponse
    {
        return $this->idempotency->create($request, function () use ($request): array {
            $body = $request->attributes->get('contract.body');
            $token = $this->tokens->issue($body->name, $body->application_id, $body->pool_id, $body->abilities, $body->expires_in_days ?? 90);

            return [$token['id'], PresentMaintenance::token(self::query()->findOrFail($token['id']), $token['token'])];
        }, fn (string $id) => PresentMaintenance::token(self::query()->findOrFail($id))); // un rejeu ne révèle jamais le jeton
    }

    public function revokeToken(Request $request): Response
    {
        $this->tokens->revoke((string) $request->route('machine_token'), $request->attributes->get('contract.body')->reason);

        return new Response(status: 204);
    }

    public function sbom(Request $request, SbomImport $imports): JsonResponse
    {
        if (strtolower(trim(explode(';', (string) $request->header('Content-Type'))[0])) !== 'application/octet-stream') {
            throw new Problem(415, 'UNSUPPORTED_MEDIA_TYPE', 'application/octet-stream attendu');
        }
        foreach (['image', 'digest'] as $required) {
            if (! is_string($request->query($required))) {
                throw Problem::invalid([$required => ['paramètre requis']]);
            }
        }
        $header = fn (string $name, string $pattern): string => preg_match($pattern, (string) $request->header($name)) === 1 ? (string) $request->header($name) : throw Problem::invalid([$name => ['en-tête absent ou invalide']]);
        $machine = self::machine($request);
        $import = $imports->receive($machine, [
            'image' => $request->query('image'), 'digest' => $request->query('digest'), 'commit' => $request->query('commit'), 'pipeline' => $request->query('pipeline'),
            'sha256' => $header('X-Content-SHA256', '/^[0-9a-f]{64}$/D'), 'size' => (int) $header('X-Content-Size', '/^[1-9]\d{0,11}$/D'),
        ], $request->getContent(true));

        return $this->import($machine, $import['id'], $import['created'] ? 202 : 200);
    }

    public function showImport(Request $request): JsonResponse
    {
        return $this->import(self::machine($request), (string) $request->route('import'), 200);
    }

    public function deployment(Request $request, DeploymentRegistry $registry, MaintenanceController $present): JsonResponse
    {
        if ($request->header('Idempotency-Key') === null) {
            throw Problem::invalid(['Idempotency-Key' => ['en-tête requis']]);
        }
        $machine = self::machine($request);

        return $this->context->run($machine->organizationId, function () use ($request, $registry, $present, $machine): JsonResponse {
            $this->tokens->assertActive($machine);
            $show = fn (string $id): array => $present->deployment($machine->applicationId, $id);

            return $this->idempotency->create($request, function () use ($request, $registry, $machine, $show): array {
                $body = $request->attributes->get('contract.body');
                $environment = Environment::query()->where(['application_id' => $machine->applicationId, 'slug' => $body->environment])->first() ?? throw Problem::invalid(['environment' => ['environnement inconnu pour cette application']]);
                $id = $registry->record(Application::query()->findOrFail($machine->applicationId), $environment->id, $body->resources, $body->version ?? null, $body->deployed_at ?? null, $machine);

                return [$id, $show($id)];
            }, $show, actor: "machine:{$machine->tokenId}");
        });
    }

    private function import(MachineIdentity $machine, string $id, int $status): JsonResponse
    {
        return $this->context->run($machine->organizationId, function () use ($machine, $id, $status): JsonResponse {
            $import = MaintenanceController::importQuery()->where('evidence_imports.application_id', $machine->applicationId)->findOrFail($id);
            $snapshot = (string) $import->getAttribute('snapshot_id');

            return new JsonResponse(['data' => PresentMaintenance::import($import, app(SnapshotStates::class)->of([$snapshot])[$snapshot] ?? null)], $status);
        });
    }

    private static function machine(Request $request): MachineIdentity
    {
        return $request->attributes->get('machine.identity');
    }

    /** @return Builder<MachineToken> */
    private static function query(): Builder
    {
        return MachineToken::query()->join('applications as a', fn ($j) => $j->on('a.organization_id', 'machine_tokens.organization_id')->on('a.id', 'machine_tokens.application_id'))
            ->select('machine_tokens.*', 'a.name as application_name')
            ->selectRaw("CASE WHEN machine_tokens.revoked_at IS NOT NULL THEN 'revoked' WHEN machine_tokens.expires_at <= clock_timestamp() THEN 'expired' ELSE 'active' END AS status");
    }
}
