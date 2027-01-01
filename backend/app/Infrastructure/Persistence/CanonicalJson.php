<?php

declare(strict_types=1);

namespace App\Infrastructure\Persistence;

/** Représentation stable : clés d'objets triées, listes et distinction {} / [] préservées. */
final class CanonicalJson
{
    public static function encode(mixed $value): string
    {
        return json_encode(self::sort($value), JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION);
    }

    private static function sort(mixed $value): mixed
    {
        if (is_object($value)) {
            $properties = get_object_vars($value);
            ksort($properties, SORT_STRING);

            return (object) array_map(self::sort(...), $properties);
        }

        return is_array($value) ? array_map(self::sort(...), $value) : $value;
    }
}
