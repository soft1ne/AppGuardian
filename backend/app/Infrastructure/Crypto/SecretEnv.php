<?php

declare(strict_types=1);

namespace App\Infrastructure\Crypto;

use RuntimeException;

/** Lit un secret depuis NOM_FILE (fichier monté) ou, à défaut, depuis NOM. */
final class SecretEnv
{
    public static function get(string $name, ?string $default = null): ?string
    {
        $file = env($name.'_FILE');
        if (! is_string($file) || $file === '') {
            $value = env($name, $default);

            return $value === null ? null : (string) $value;
        }
        $content = is_readable($file) ? file_get_contents($file) : false;
        $secret = $content === false ? '' : rtrim($content, "\r\n");
        if ($secret === '') {
            // Ni le chemin complet ni le contenu ne figurent dans l'erreur.
            throw new RuntimeException("Secret {$name} absent ou illisible.");
        }

        return $secret;
    }
}
