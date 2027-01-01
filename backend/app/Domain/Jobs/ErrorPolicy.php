<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

/** Table des reprises (dossier 6.5). Le serveur décide ; l'agent peut seulement renoncer à un retry. */
final class ErrorPolicy
{
    private const array TRANSIENT = ['NETWORK_TIMEOUT', 'UPSTREAM_429', 'UPSTREAM_5XX', 'WORKER_LOST', 'TRANSIENT_STORAGE'];

    public static function isRetryable(string $code): bool
    {
        return in_array($code, self::TRANSIENT, true);
    }

    /** Délai avant la tentative suivante, jitter compris. */
    public static function delay(int $attemptsDone): int
    {
        /** @var non-empty-list<int> $delays */
        $delays = config('guardian.jobs.retry_delays');

        return $delays[min(max($attemptsDone, 1), count($delays)) - 1] + random_int(0, (int) config('guardian.jobs.retry_jitter'));
    }
}
