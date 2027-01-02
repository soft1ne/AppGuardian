<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Ci\MachineTokens;
use App\Support\Problem;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class AuthenticateMachine
{
    public function __construct(private readonly MachineTokens $tokens) {}

    public function handle(Request $request, Closure $next, string $ability): Response
    {
        if (preg_match('/^Bearer (gci_[A-Za-z0-9_-]{43})$/D', (string) $request->headers->get('Authorization', ''), $match) !== 1) {
            throw new Problem(401, 'UNAUTHENTICATED', 'Jeton de CI requis');
        }
        $identity = $this->tokens->authenticate($match[1]);
        if (! in_array($ability, $identity->abilities, true)) {
            throw new Problem(403, 'FORBIDDEN', 'Ce jeton n\'a pas ce droit');
        }
        $request->attributes->set('machine.identity', $identity);

        return $next($request);
    }
}
