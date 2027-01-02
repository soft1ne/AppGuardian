<?php

declare(strict_types=1);

namespace App\Infrastructure\Persistence;

use App\Support\Problem;
use Closure;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/** Pagination par curseur opaque, triée par une colonne puis par UUID. */
final class CursorPage
{
    /**
     * @template M of Model
     *
     * @param  Builder<M>  $query
     * @param  Closure(M, mixed): array<string, mixed>  $present  reçoit aussi ce que $load a chargé pour la page
     * @param  'timestamptz'|'text'|'smallint'  $type
     * @param  (Closure(Collection<int, M>): mixed)|null  $load
     */
    public static function respond(Request $request, Builder $query, Closure $present, string $column = 'created_at', string $type = 'timestamptz', bool $ascending = false, ?Closure $load = null): JsonResponse
    {
        $limit = (int) $request->query('limit', '25');
        $table = $query->getModel()->getTable();
        if (is_string($cursor = $request->query('cursor'))) {
            [$value, $id] = self::decode($cursor, $type);
            $query->whereRaw("({$table}.{$column}, {$table}.id) ".($ascending ? '>' : '<')." (?::{$type}, ?::uuid)", [$value, $id]);
        }
        $rows = $query->orderBy("{$table}.{$column}", $ascending ? 'asc' : 'desc')->orderBy("{$table}.id", $ascending ? 'asc' : 'desc')->limit($limit + 1)->get();
        $next = null;
        if ($rows->count() > $limit) {
            $rows = $rows->take($limit);
            $last = $rows->last();
            $next = rtrim(strtr(base64_encode(json_encode([$last?->getRawOriginal($column), $last?->getKey()], JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        }

        $loaded = $load === null ? null : $load($rows);

        return new JsonResponse(['data' => $rows->map(fn ($row) => $present($row, $loaded))->values(), 'meta' => ['next_cursor' => $next]]);
    }

    /** @return array{string, string} */
    private static function decode(string $cursor, string $type): array
    {
        $value = json_decode((string) base64_decode(strtr($cursor, '-_', '+/'), true), true);
        $valid = is_array($value) && array_keys($value) === [0, 1] && is_string($value[1]) && preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/D', $value[1]) && match ($type) {
            'timestamptz' => is_string($value[0]) && preg_match('/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d{1,6})?\+00$/D', $value[0]),
            'text' => is_string($value[0]) && ! str_contains($value[0], "\0"),
            'smallint' => is_int($value[0]) && abs($value[0]) < 32768,
            default => false,
        };
        if (! $valid) {
            throw Problem::invalid(['cursor' => ['curseur invalide']]);
        }

        return [(string) $value[0], $value[1]];
    }
}
