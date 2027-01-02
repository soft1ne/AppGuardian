<?php

declare(strict_types=1);

namespace App\Infrastructure\Crypto;

/** Seconde barrière côté serveur : l'agent expurge déjà ses messages avant envoi. */
final class Redactor
{
    private const array PATTERNS = [
        '#\b([a-z][a-z0-9+.-]*://)[^/\s:@]*:[^/\s@]*@#i' => '$1[REDACTED]@',
        '#\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}#i' => '$1 [REDACTED]',
        '#\b(password|passwd|secret|token|api[_-]?key|authorization)(["\']?\s*[:=]\s*["\']?)[^\s"\',;]+#i' => '$1$2[REDACTED]',
        '#\b(glpat-|gh[pousr]_|github_pat_|xox[abpr]-|AKIA|agt_|enr_|lse_|gci_)[A-Za-z0-9_-]{8,}#' => '[REDACTED]',
        '#\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*#' => '[REDACTED]',
    ];

    /** Formes reconnaissables à coup sûr. Pour les textes d'un inventaire, où « token validation » est un titre légitime. */
    public static function tokens(string $text): string
    {
        return (string) preg_replace([
            '#\b([a-z][a-z0-9+.-]*://)[^/\s:@]*:[^/\s@]*@#i',
            '#\b(glpat-|gh[pousr]_|github_pat_|xox[abpr]-|AKIA|agt_|enr_|lse_|gci_)[A-Za-z0-9_-]{8,}#',
            '#\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*#',
        ], ['$1[REDACTED]@', '[REDACTED]', '[REDACTED]'], $text);
    }

    public static function clean(string $text, int $max = 500): string
    {
        $text = (string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', mb_scrub($text));
        $text = (string) preg_replace(array_keys(self::PATTERNS), array_values(self::PATTERNS), $text);

        return mb_substr($text, 0, $max);
    }
}
