<?php

declare(strict_types=1);

namespace App\Domain\Identity;

enum Role: string
{
    case Owner = 'owner';
    case Admin = 'admin';
    case Security = 'security';
    case Maintainer = 'maintainer';
    case Viewer = 'viewer';

    public function allows(Permission $permission): bool
    {
        return in_array($this, $permission->roles(), true);
    }
}
