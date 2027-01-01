<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Installation\InstallationState;
use App\Support\Problem;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Aucune mission, aucun enrôlement et aucun retour d'agent avant la fin du contrôle d'une restauration (ADR-031). */
final class RefuseAgentsAfterRestore
{
    public function __construct(private readonly InstallationState $state) {}

    public function handle(Request $request, Closure $next): Response
    {
        if ($this->state->restored()) {
            throw new Problem(503, 'INSTALLATION_RESTORED', 'Restauration en cours de contrôle', 'L\'exploitant doit terminer la procédure de restauration.', retryAfter: 60);
        }

        return $next($request);
    }
}
