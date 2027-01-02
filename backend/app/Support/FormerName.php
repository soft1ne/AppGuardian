<?php

declare(strict_types=1);

namespace App\Support;

/** Réglages et commandes écrits avant le changement de nom du produit (ADR-045). Le nom actuel l'emporte toujours. */
final class FormerName
{
    /** Recopie GUARDIAN_X vers PERENIQ_X s'il manque : un réglage de conservation ou de quota n'est jamais perdu en silence. */
    public static function environment(): void
    {
        foreach (getenv() + $_SERVER as $name => $value) {
            $current = str_starts_with((string) $name, 'GUARDIAN_') ? 'PERENIQ_'.substr((string) $name, 9) : null;
            if ($current !== null && is_string($value) && getenv($current) === false && ! isset($_SERVER[$current]) && ! isset($_ENV[$current])) {
                $_SERVER[$current] = $_ENV[$current] = $value;
            }
        }
    }

    /**
     * @param  list<string>  $arguments
     * @return list<string>
     */
    public static function command(array $arguments): array
    {
        if (str_starts_with($arguments[1] ?? '', 'guardian:')) {
            $arguments[1] = 'pereniq:'.substr($arguments[1], 9);
            fwrite(STDERR, "Cette commande s'appelle désormais {$arguments[1]}.\n");
        }

        return $arguments;
    }
}
