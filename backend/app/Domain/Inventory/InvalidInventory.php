<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use RuntimeException;

/** Le résultat de l'agent est refusé. Le code est affichable ; il ne reprend jamais le contenu reçu. */
final class InvalidInventory extends RuntimeException
{
    public function __construct(public readonly string $errorCode)
    {
        parent::__construct($errorCode);
    }
}
