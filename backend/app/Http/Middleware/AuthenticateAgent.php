<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Agents\Enrollment;
use App\Support\Problem;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class AuthenticateAgent
{
    public function __construct(private readonly Enrollment $enrollment) {}

    public function handle(Request $request, Closure $next): Response
    {
        $token = $request->headers->get('Authorization', '');
        if (preg_match('/^Bearer (agt_[A-Za-z0-9_-]{43})$/', (string) $token, $match) !== 1) {
            throw new Problem(401, 'UNAUTHENTICATED', 'Jeton agent requis');
        }
        $request->attributes->set('agent.identity', $this->enrollment->authenticate($match[1]));

        return $next($request);
    }
}
