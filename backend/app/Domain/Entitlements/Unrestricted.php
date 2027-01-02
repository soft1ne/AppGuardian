<?php

declare(strict_types=1);

namespace App\Domain\Entitlements;

/** Aucune licence n'existe encore : tout est permis, et cela se voit ici plutôt que dans chaque appelant. */
final class Unrestricted implements Entitlements
{
    public function allows(Feature $feature): bool
    {
        return true;
    }

    public function limit(Limit $limit): ?int
    {
        return null;
    }
}
