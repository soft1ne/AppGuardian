<?php

declare(strict_types=1);

namespace App\Domain\Evaluation;

/**
 * Combinaisons dont le recalcul a été comparé à une analyse directe (docs/architecture/couverture-sbom.md).
 * Une seule valeur différente, et le résultat n'est que partiel : rien n'est généralisé au-delà de ce qui est démontré.
 *
 * @phpstan-type Ecosystem array{state: 'complete'|'partial', packages: int, not_evaluated: int, reasons: list<string>}
 */
final class Qualification
{
    /** SBOM produites par l'agent à partir des fichiers de verrouillage d'un dépôt. */
    public const array SOURCE = ['npm', 'composer', 'pypi', 'golang', 'gem', 'cargo', 'nuget'];

    /** SBOM d'images importées : générateur, version, format, système, puis écosystèmes prouvés. */
    private const array IMPORTS = [
        ['syft', '1.58.0', '1.6', 'debian', ['deb', ...self::INSTALLED]],
        ['syft', '1.58.0', '1.6', 'alpine', ['apk', ...self::INSTALLED]],
        ['trivy', '0.77.0', '1.7', 'debian', ['deb', ...self::INSTALLED]],
        ['trivy', '0.77.0', '1.7', 'alpine', ['apk', ...self::INSTALLED]],
    ];

    /** Bibliothèques installées dans une image. Rust et Java ne sont pas qualifiés, ni les exécutables hors paquets (« generic »). */
    private const array INSTALLED = ['npm', 'composer', 'pypi', 'gem', 'nuget', 'golang'];

    /** @return list<string> écosystèmes que cette provenance sait lister en entier */
    public static function import(?string $generator, ?string $version, ?string $spec, ?string $system): array
    {
        foreach (self::IMPORTS as [$g, $v, $s, $y, $ecosystems]) {
            if ([$g, $v, $s, $y] === [$generator, $version, $spec, $system]) {
                return $ecosystems;
            }
        }

        return [];
    }

    /**
     * @param  list<object{ecosystem: string, packages: int, not_evaluated: int, reasons: list<string>}>  $reported
     * @param  list<string>  $qualified
     * @param  ?string  $degraded  motif qui vaut pour tout le document : base absente, inventaire incomplet…
     * @return array<string, Ecosystem>
     */
    public static function apply(array $reported, array $qualified, ?string $degraded): array
    {
        $out = [];
        foreach ($reported as $e) {
            $reasons = $e->reasons;
            if (! in_array($e->ecosystem, $qualified, true)) {
                $reasons[] = 'combination_not_qualified';
            }
            if ($e->not_evaluated > 0 && $e->reasons === []) {
                $reasons[] = 'packages_not_evaluated';
            }
            if ($degraded !== null) {
                $reasons[] = $degraded;
            }
            $out[$e->ecosystem] = ['state' => $reasons === [] ? 'complete' : 'partial', 'packages' => $e->packages, 'not_evaluated' => $e->not_evaluated, 'reasons' => array_values(array_unique($reasons))];
        }
        // Un écosystème qualifié mais absent du document est un fait constaté, pas un oubli : il compte comme couvert.
        foreach (array_diff($qualified, array_keys($out)) as $ecosystem) {
            $out[$ecosystem] = ['state' => $degraded === null ? 'complete' : 'partial', 'packages' => 0, 'not_evaluated' => 0, 'reasons' => $degraded === null ? [] : [$degraded]];
        }
        ksort($out);

        return $out;
    }
}
