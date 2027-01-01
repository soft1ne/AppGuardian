<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use App\Domain\Tenancy\TenantModel;

/** Dépôt rattaché. « Resource » est un nom réservé pour l'analyse statique de PHP. */
final class LinkedResource extends TenantModel
{
    protected $table = 'resources';
}
