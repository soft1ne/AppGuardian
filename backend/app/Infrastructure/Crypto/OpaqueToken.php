<?php

declare(strict_types=1);

namespace App\Infrastructure\Crypto;

/** Jeton de 256 bits aléatoires. Seule son empreinte est stockée ; l'entropie rend un sel inutile. */
final class OpaqueToken
{
    private function __construct(#[\SensitiveParameter] public readonly string $plain, public readonly string $hash) {}

    /** @param 'agt'|'enr'|'lse'|'gci' $prefix */
    public static function generate(string $prefix): self
    {
        $plain = $prefix.'_'.rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');

        return new self($plain, self::hash($plain));
    }

    public static function hash(#[\SensitiveParameter] string $plain): string
    {
        return hash('sha256', 'appguardian-token-v1:'.$plain);
    }
}
