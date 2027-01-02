<?php

declare(strict_types=1);

namespace App\Domain\Entitlements;

/** Droits commerciaux de l'organisation courante (ADR-044). Jamais une permission, jamais un assouplissement de sécurité. */
interface Entitlements
{
    public function allows(Feature $feature): bool;

    /** @return ?int null : illimité */
    public function limit(Limit $limit): ?int;
}
