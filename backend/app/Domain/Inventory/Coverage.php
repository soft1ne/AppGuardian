<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use Carbon\CarbonImmutable;

/**
 * Couverture recalculée par le serveur à partir du profil. Elle ne peut que dégrader ce que l'agent déclare :
 * un scanner absent, une base périmée ou un contenu masqué n'est jamais « complet ».
 *
 * @phpstan-type Run array{name: string, version: string, status: string, error_code: ?string, ecosystems: list<string>, unsupported: list<string>, bundle_id: ?string, knowledge_at: ?string}
 */
final class Coverage
{
    private const array PROFILES = ['source-standard-v1' => ['trivy', 'syft', 'gitleaks', 'eol']];

    /** Contenus du dépôt que les outils n'ont pas pu voir. */
    private const array HIDDEN = ['path_skipped', 'submodule_skipped', 'lfs_content_skipped', 'lockfiles_truncated'];

    /**
     * @param  CarbonImmutable  $at  fin de l'analyse, à l'heure du serveur
     * @return list<Run>
     */
    public static function runs(string $profile, object $result, CarbonImmutable $at): array
    {
        $declared = [];
        foreach ($result->scanners as $scanner) {
            if (isset($declared[$scanner->name])) {
                throw new InvalidInventory('COVERAGE_INCONSISTENT');
            }
            $declared[$scanner->name] = $scanner;
        }
        $runs = [];
        foreach (self::PROFILES[$profile] as $name) {
            $runs[] = self::run($name, $declared[$name] ?? null, $result, $at);
        }

        return $runs;
    }

    /**
     * @param  list<Run>  $runs
     * @return 'complete'|'partial'|'error'
     */
    public static function completeness(array $runs): string
    {
        $status = array_column($runs, 'status');

        return match (true) {
            array_all($status, fn ($s) => $s === 'complete') => 'complete',
            array_intersect($status, ['complete', 'partial']) !== [] => 'partial',
            default => 'error',
        };
    }

    /** @return Run */
    private static function run(string $name, ?object $s, object $result, CarbonImmutable $at): array
    {
        $run = [
            'name' => $name, 'version' => $s->version ?? 'unknown', 'status' => $s->status ?? 'error', 'error_code' => $s === null ? 'SCANNER_MISSING' : ($s->error_code ?? null),
            'ecosystems' => $s->coverage->ecosystems ?? [], 'unsupported' => $s->coverage->unsupported ?? [],
            'bundle_id' => $s->knowledge->bundle_id ?? null, 'knowledge_at' => $s->knowledge->updated_at ?? null,
        ];
        $usable = in_array($run['status'], ['complete', 'partial'], true);
        // L'agent ne peut pas annoncer à la fois un outil abouti et non abouti, ni un inventaire sans SBOM.
        if ($usable && (in_array("{$name}_not_completed", $result->warnings, true) || ($name === 'syft' && $result->artifacts->sbom === null))) {
            throw new InvalidInventory('COVERAGE_INCONSISTENT');
        }
        $known = $run['knowledge_at'] === null ? null : CarbonImmutable::parse($run['knowledge_at']);
        // Une base « du futur » rendrait toutes les suivantes plus anciennes qu'elle : plus rien ne serait jamais résolu.
        if ($known !== null && $known->greaterThan($at->addDay())) {
            throw new InvalidInventory('KNOWLEDGE_DATE_INVALID');
        }
        $degraded = match (true) {
            ! $usable => null,
            $name === 'trivy' && $known === null => 'KNOWLEDGE_MISSING',
            $name === 'trivy' && ($s->knowledge->stale || $known->lessThan(self::staleBefore($at))) => 'KNOWLEDGE_STALE',
            array_intersect(self::HIDDEN, $result->warnings) !== [] => 'CONTENT_SKIPPED',
            $name !== 'gitleaks' && in_array('lockfile_not_analysed', $result->warnings, true) => 'LOCKFILE_NOT_ANALYSED',
            $run['unsupported'] !== [] => 'ECOSYSTEM_UNSUPPORTED',
            default => null,
        };
        if ($degraded !== null) {
            $run = ['status' => 'partial', 'error_code' => $run['error_code'] ?? $degraded] + $run;
        } elseif ($run['status'] === 'partial') {
            $run['error_code'] ??= 'PARTIAL_COVERAGE';
        }

        return $run;
    }

    public static function staleBefore(CarbonImmutable $at): CarbonImmutable
    {
        return $at->subDays((int) config('guardian.freshness.knowledge_days'));
    }
}
