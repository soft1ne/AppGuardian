<?php

declare(strict_types=1);

namespace App\Infrastructure\Persistence;

use App\Support\Problem;
use Closure;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/** Pagination par curseur opaque, triée par date décroissante puis UUID. */
final class CursorPage
{
    /**
     * @template M of Model
     *
     * @param  Builder<M>  $query
     * @param  Closure(M): array<string, mixed>  $present
     */
    public static function respond(Request $request, Builder $query, Closure $present, string $column = 'created_at'): JsonResponse
    {
        $limit = (int) $request->query('limit', '25');
        $table = $query->getModel()->getTable();
        if (is_string($cursor = $request->query('cursor'))) {
            [$date, $id] = self::decode($cursor);
            $query->whereRaw("({$table}.{$column}, {$table}.id) < (?::timestamptz, ?::uuid)", [$date, $id]);
        }
        $rows = $query->orderByDesc("{$table}.{$column}")->orderByDesc("{$table}.id")->limit($limit + 1)->get();
        $next = null;
        if ($rows->count() > $limit) {
            $rows = $rows->take($limit);
            $last = $rows->last();
            $next = rtrim(strtr(base64_encode(json_encode([$last?->getRawOriginal($column), $last?->getKey()], JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        }

        return new JsonResponse(['data' => $rows->map($present)->values(), 'meta' => ['next_cursor' => $next]]);
    }

    /** @return array{string, string} */
    private static function decode(string $cursor): array
    {
        $value = json_decode((string) base64_decode(strtr($cursor, '-_', '+/'), true), true);
        if (! is_array($value) || count($value) !== 2 || ! is_string($value[0] ?? null) || ! is_string($value[1] ?? null)
            || ! preg_match('/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d{1,6})?\+00$/', $value[0]) || ! preg_match('/^[0-9a-f-]{36}$/', $value[1])) {
            throw Problem::invalid(['cursor' => ['curseur invalide']]);
        }

        return [$value[0], $value[1]];
    }
}
