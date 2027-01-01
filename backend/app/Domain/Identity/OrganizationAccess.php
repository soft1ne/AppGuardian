<?php

declare(strict_types=1);

namespace App\Domain\Identity;

/** Rôle de l'utilisateur courant dans l'organisation de la requête (durée de vie : une requête). */
final class OrganizationAccess
{
    public function __construct(private ?Role $role = null) {}

    public function grant(Role $role): void
    {
        $this->role = $role;
    }

    public function allows(Permission $permission): bool
    {
        return $this->role?->allows($permission) ?? false;
    }
}
