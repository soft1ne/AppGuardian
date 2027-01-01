<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Redis;
use Throwable;

/** États agrégés seulement : aucun détail interne n'est exposé. */
final class HealthController
{
    public function live(): JsonResponse
    {
        return new JsonResponse(['status' => 'alive']);
    }

    public function ready(): JsonResponse
    {
        try {
            $applied = DB::table('migrations')->orderBy('migration')->pluck('migration')->all();
            $expected = array_map(fn (string $f) => basename($f, '.php'), glob(database_path('migrations/*.php')) ?: []);
            sort($expected);
            if ($applied !== $expected) {
                Log::error('readiness_schema_mismatch', ['applied' => count($applied), 'expected' => count($expected)]);

                return new JsonResponse(['status' => 'unavailable'], 503);
            }
        } catch (Throwable $e) {
            Log::error('readiness_database_unavailable', ['exception' => $e::class]);

            return new JsonResponse(['status' => 'unavailable'], 503);
        }
        try {
            Redis::connection()->command('ping');
        } catch (Throwable $e) {
            // Le protocole agent fonctionne sans Redis : état dégradé, pas indisponible.
            Log::warning('readiness_redis_unavailable', ['exception' => $e::class]);

            return new JsonResponse(['status' => 'degraded']);
        }

        return new JsonResponse(['status' => 'ready']);
    }
}
