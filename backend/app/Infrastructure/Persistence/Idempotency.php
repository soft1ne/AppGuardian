<?php

declare(strict_types=1);

namespace App\Infrastructure\Persistence;

use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

/**
 * Idempotency-Key pour les créations. L'enregistrement est dans la transaction de la requête :
 * un échec ne mémorise rien. L'autorisation a déjà été revérifiée par les middlewares.
 */
final class Idempotency
{
    public function __construct(private readonly TenantContext $context) {}

    /**
     * @param  Closure(): array{string, array<string, mixed>}  $create  identifiant et représentation
     * @param  Closure(string): array<string, mixed>  $replay  représentation sans secret à partir de l'identifiant
     * @param  ?string  $actor  appelant autre qu'un utilisateur : ses clés ne croisent jamais celles d'un autre
     */
    public function create(Request $request, Closure $create, Closure $replay, int $status = 201, ?string $actor = null): JsonResponse
    {
        $key = $request->header('Idempotency-Key');
        if ($key === null) {
            return new JsonResponse(['data' => $create()[1]], $status);
        }
        if (! preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/', $key)) {
            throw Problem::invalid(['Idempotency-Key' => ['UUID attendu']]);
        }
        $scope = [
            'organization_id' => $this->context->id(),
            'actor_scope' => $actor ?? 'user:'.$request->user()?->getAuthIdentifier(),
            'endpoint' => $request->method().' '.$request->path(),
            'key' => $key,
        ];
        $hash = hash('sha256', CanonicalJson::encode($request->attributes->get('contract.body')));
        DB::table('idempotency_records')->where($scope)->where('expires_at', '<=', DB::raw('clock_timestamp()'))->delete();
        // Une requête concurrente de même clé attend ici la fin de la première transaction.
        $inserted = DB::table('idempotency_records')->insertOrIgnore($scope + [
            'request_hash' => $hash,
            'expires_at' => now()->addHours((int) config('guardian.retention.idempotency_hours')),
        ]);
        if ($inserted === 0) {
            $record = DB::table('idempotency_records')->where($scope)->first();
            if ($record === null || ! hash_equals($record->request_hash, $hash)) {
                throw Problem::conflict('IDEMPOTENCY_CONFLICT', 'Clé d\'idempotence déjà utilisée avec un autre contenu');
            }

            return new JsonResponse(['data' => $replay($record->response_ref)], (int) $record->response_status);
        }
        [$id, $data] = $create();
        DB::table('idempotency_records')->where($scope)->update(['response_status' => $status, 'response_ref' => $id]);

        return new JsonResponse(['data' => $data], $status);
    }
}
