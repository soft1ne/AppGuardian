<?php

declare(strict_types=1);

namespace App\Domain\Agents;

use Closure;
use Illuminate\Support\Facades\DB;

/**
 * Places d'attente longue. Chaque attente occupe un thread HTTP : sans plafond, un seul agent compromis
 * bloquerait toute l'installation. Verrous advisory de session PostgreSQL : rendus même si le processus meurt,
 * sans transaction ouverte et sans Redis.
 */
final class PollSlots
{
    /**
     * @param  Closure(): void  $wait
     * @return bool faux si aucune place n'est libre ; $wait n'est alors pas exécuté
     */
    public function hold(AgentIdentity $identity, Closure $wait): bool
    {
        try {
            if (! $this->take("agent:{$identity->agentId}:", 1)
                || ! $this->take("org:{$identity->organizationId}:", (int) config('guardian.polling.per_organization'))
                || ! $this->take('total:', (int) config('guardian.polling.total'))) {
                return false;
            }
            $wait();

            return true;
        } finally {
            DB::select('SELECT pg_advisory_unlock_all()');
        }
    }

    private function take(string $prefix, int $places): bool
    {
        return DB::selectOne(
            "SELECT i FROM generate_series(1, ?::int) i WHERE pg_try_advisory_lock(hashtextextended('guardian-poll:' || ? || i, 0)) LIMIT 1",
            [$places, $prefix],
        ) !== null;
    }
}
