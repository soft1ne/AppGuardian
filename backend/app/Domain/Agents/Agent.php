<?php

declare(strict_types=1);

namespace App\Domain\Agents;

use App\Domain\Tenancy\TenantModel;
use Illuminate\Database\Eloquent\Builder;

final class Agent extends TenantModel
{
    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['capabilities' => 'array', 'last_seen_at' => 'immutable_datetime', 'revoked_at' => 'immutable_datetime'];
    }

    /**
     * Ajoute « connectivity », dérivée à la lecture avec l'heure PostgreSQL : jamais de statut périmé en base.
     *
     * @return Builder<self>
     */
    public static function withConnectivity(): Builder
    {
        return self::query()->select('agents.*')->selectRaw(
            "CASE WHEN last_seen_at IS NULL THEN 'never_seen'
                  WHEN last_seen_at > clock_timestamp() - make_interval(secs => ?) THEN 'online' ELSE 'offline' END AS connectivity",
            [(int) config('guardian.agents.offline_after')],
        );
    }
}
