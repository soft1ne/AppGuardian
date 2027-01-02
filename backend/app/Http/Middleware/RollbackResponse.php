<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use RuntimeException;
use Symfony\Component\HttpFoundation\Response;

/** Annule la transaction tenant tout en conservant la réponse d'erreur déjà produite. */
final class RollbackResponse extends RuntimeException
{
    public function __construct(public readonly Response $response)
    {
        parent::__construct('rollback');
    }
}
