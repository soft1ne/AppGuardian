<?php

declare(strict_types=1);

namespace App\Domain\Remediation;

use App\Domain\Inventory\Coverage;
use Carbon\CarbonImmutable;

/**
 * Verdict sur une correction, à partir des seuls faits de l'agent (ADR-037). Fonction pure.
 * Ce qui n'est pas établi est « unknown », et « unknown » n'est jamais un accord. Le fonctionnement n'est jamais évalué ici.
 *
 * @phpstan-import-type Rules from Policy
 *
 * @phpstan-type Check array{code: string, state: string, details: list<string>}
 */
final class Judge
{
    private const array RANK = ['none' => 0, 'low' => 1, 'medium' => 2, 'high' => 3, 'unknown' => 4, 'critical' => 5];

    private const int DETAILS = 50;

    /**
     * @param  object  $proposal  contenu attendu : content_digest, changes
     * @param  Rules  $rules
     * @param  list<object>  $exceptions
     * @return array{verdict: 'verified'|'refused'|'unknown', current: bool, checks: list<Check>, risks: list<string>, exceptions: list<string>}
     */
    public static function decide(object $result, object $proposal, string $package, ?bool $major, bool $allowRecent, array $rules, array $exceptions, CarbonImmutable $at): array
    {
        $used = [];
        $waived = function (string $rule, string $name, string $version) use ($exceptions, &$used): bool {
            $found = array_find($exceptions, fn (object $e) => $e->rule === $rule && $e->package === $name && $e->version === ltrim($version, 'v'));
            if ($found !== null) {
                $used[] = $found->id;
            }

            return $found !== null;
        };
        $checks = [];
        $check = function (string $code, string $state, array $details = []) use (&$checks): void {
            $checks[] = ['code' => $code, 'state' => $state, 'details' => array_slice(array_values(array_unique($details)), 0, self::DETAILS)];
        };

        $check('scope', $result->violations === [] ? 'passed' : 'failed', $result->violations);
        // La vérification a relu le dépôt elle-même : elle doit retrouver exactement le changement annoncé à la préparation.
        $check('coherence', $result->content_digest === $proposal->content_digest && $result->changes == $proposal->changes ? 'passed' : 'failed');
        $check('target', $result->target_reached && ($major !== true || $rules['allow_major']) ? 'passed' : 'failed', $major === true && ! $rules['allow_major'] ? ['major_not_allowed'] : []);
        $check('base', $result->base_is_current ? 'passed' : 'failed');

        $inconclusive = self::inconclusive($result, $at);
        $check('analysis', $inconclusive === null ? 'passed' : 'unknown', $inconclusive === null ? [] : [$inconclusive]);
        if ($inconclusive !== null) {
            $check('resolved', 'unknown');
            $check('introduced', 'unknown');
        } else {
            $mine = fn (array $list): array => array_column(array_filter($list, fn (object $v) => $v->package === $package), 'id');
            $check('resolved', $mine($result->vulnerabilities->fixed) !== [] ? 'passed' : 'failed', $mine($result->vulnerabilities->remaining));
            $state = 'passed';
            $details = [];
            foreach ($result->vulnerabilities->introduced as $v) {
                if (self::RANK[$v->severity] <= self::RANK[$rules['max_introduced_severity']]) {
                    continue;
                }
                $details[] = "{$v->id} {$v->package} {$v->version}";
                $state = ! $waived('introduced_vulnerability', $v->package, $v->version) ? 'failed' : ($state === 'failed' ? 'failed' : 'waived');
            }
            $check('introduced', $state, $details);
        }
        $state = 'passed';
        $details = [];
        foreach ($result->changes->install_scripts as $s) {
            $details[] = "{$s->name} {$s->version}";
            if (! $rules['allow_install_scripts']) {
                $state = ! $waived('install_script', $s->name, $s->version) ? 'failed' : ($state === 'failed' ? 'failed' : 'waived');
            }
        }
        $check('install_scripts', $state, $details);
        // Le délai de prudence est appliqué par le relais de la zone : sans exception, une version trop récente n'a pas pu être obtenue.
        $check('release_age', $allowRecent ? 'waived' : 'passed');
        $check('functional', 'not_performed');

        $states = array_column($checks, 'state', 'code');
        $decisive = array_diff_key($states, ['functional' => 0]);

        return [
            'verdict' => in_array('failed', $decisive, true) ? 'refused' : (in_array('unknown', $decisive, true) ? 'unknown' : 'verified'),
            'current' => $states['base'] === 'passed',
            'checks' => $checks,
            'risks' => array_values(array_filter([
                $major === false ? null : 'major_change', // inconnu est traité comme majeur
                $result->changes->install_scripts === [] ? null : 'install_script',
                $used === [] && ! $allowRecent ? null : 'exception_used',
            ])),
            'exceptions' => array_values(array_unique($used)),
        ];
    }

    /** @param list<Check> $checks */
    public static function reason(array $checks): string
    {
        foreach (['failed', 'unknown'] as $state) {
            $found = array_find($checks, fn (array $c) => $c['state'] === $state);
            if ($found !== null) {
                return "{$found['code']}_{$state}";
            }
        }

        return 'not_verified';
    }

    private static function inconclusive(object $result, CarbonImmutable $at): ?string
    {
        $knowledge = $result->analysis->knowledge;
        $date = $knowledge === null ? null : CarbonImmutable::parse($knowledge->updated_at);

        return match (true) {
            $result->analysis->state === 'error', $result->vulnerabilities === null => 'analysis_failed',
            $date === null => 'knowledge_missing',
            $date->greaterThan($at->addDay()) => 'knowledge_date_invalid',
            $knowledge->stale || $date->lessThan(Coverage::staleBefore($at)) => 'knowledge_stale',
            $result->analysis->state !== 'complete' => 'partial_coverage',
            default => null,
        };
    }
}
