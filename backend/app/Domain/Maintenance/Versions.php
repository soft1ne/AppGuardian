<?php

declare(strict_types=1);

namespace App\Domain\Maintenance;

/** Comparaison prudente : seules les versions numériques usuelles se comparent. Pour les autres, aucune cible n'est proposée. */
final class Versions
{
    public static function comparable(string $version): bool
    {
        return preg_match('/^v?\d{1,9}(\.\d{1,9}){0,3}([-+.]?[A-Za-z][0-9A-Za-z.-]{0,40})?$/D', $version) === 1;
    }

    public static function compare(string $a, string $b): int
    {
        // « 1.2 » et « 1.2.0 » désignent la même version.
        $pad = function (string $v): string {
            preg_match('/^v?([\d.]*\d)(.*)$/D', $v, $m);

            return implode('.', array_pad(explode('.', $m[1] ?? '0'), 4, '0')).($m[2] ?? '');
        };

        return version_compare($pad($a), $pad($b));
    }

    public static function major(string $version): string
    {
        $parts = explode('.', ltrim($version, 'v'));

        // Avant 1.0, c'est le deuxième nombre qui annonce une rupture.
        return $parts[0] === '0' ? '0.'.($parts[1] ?? '0') : $parts[0];
    }

    /**
     * Plus petite version qui corrige tous les problèmes connus.
     *
     * @param  list<string>  $from  versions utilisées
     * @param  list<list<string>>  $fixes  versions corrigées, par problème
     * @return array{to: ?string, complete: bool, major: ?bool}
     */
    public static function target(array $from, array $fixes): array
    {
        // Certains avis publient « >=4.17.19 » : la borne est la première version corrigée. Toute autre plage reste illisible.
        $fixes = array_map(fn (array $f) => array_map(fn (string $v) => (string) preg_replace('/^>=\s*(?=v?\d[^\s,<>|]*$)/D', '', $v), $f), $fixes);
        $known = array_values(array_filter(array_map(fn (array $f) => array_values(array_filter($f, self::comparable(...))), $fixes)));
        $complete = count($known) === count($fixes);
        if ($known === [] || $from === [] || ! array_all($from, self::comparable(...))) {
            return ['to' => null, 'complete' => false, 'major' => null];
        }
        usort($from, self::compare(...));
        $highest = $from[count($from) - 1];
        $to = $highest;
        // Chaque tour élève la cible jusqu'à la première version qui corrige le problème encore présent ; elle ne redescend jamais.
        for ($i = 0; $i < 200; $i++) {
            $open = array_find($known, fn (array $fix) => ! self::fixed($to, $fix, $highest));
            if ($open === null) {
                break;
            }
            usort($open, self::compare(...));
            $next = array_find($open, fn (string $v) => self::compare($v, $to) > 0);
            if ($next === null) {
                // Aucune correction publiée n'est plus haute que la version utilisée.
                $known = array_values(array_filter($known, fn (array $fix) => array_diff($fix, $open) !== []));
                $complete = false;

                continue;
            }
            $to = $next;
        }

        return $to === $highest ? ['to' => null, 'complete' => false, 'major' => null] : ['to' => ltrim($to, 'v'), 'complete' => $complete, 'major' => array_any($from, fn (string $v) => self::major($v) !== self::major($to))];
    }

    /**
     * « 1.2.5, 2.0.3 » : 2.0.1 n'est pas corrigée, bien que supérieure à 1.2.5.
     * « 2.0.0, 3.0.0, 3.32.1 » depuis 3.3.7 : seule 3.32.1 compte, les autres bornes sont déjà dépassées.
     *
     * @param  list<string>  $fix
     */
    private static function fixed(string $version, array $fix, string $used): bool
    {
        if ($version === $used) {
            return false; // la version utilisée est signalée : elle n'est pas corrigée, quoi que dise la comparaison
        }
        $ahead = array_values(array_filter($fix, fn (string $f) => self::compare($f, $used) > 0));
        $minor = fn (string $v): string => implode('.', array_slice(explode('.', ltrim($v, 'v').'.0'), 0, 2));
        // Une correction de la même branche mineure décide. Sinon il faut dépasser toutes celles de la même version majeure.
        foreach ([$minor, self::major(...)] as $branchOf) {
            $branch = array_filter($ahead, fn (string $f) => $branchOf($f) === $branchOf($version));
            if ($branch !== []) {
                return array_all($branch, fn (string $f) => self::compare($version, $f) >= 0);
            }
        }

        return array_any($ahead, fn (string $f) => self::compare($version, $f) >= 0);
    }
}
