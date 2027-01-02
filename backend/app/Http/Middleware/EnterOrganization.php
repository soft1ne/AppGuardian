<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Domain\Audit\Audit;
use App\Domain\Identity\OrganizationAccess;
use App\Domain\Identity\Role;
use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Closure;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Symfony\Component\HttpFoundation\Response;

/**
 * Exécute toute la requête dans une transaction au contexte du tenant, après contrôle d'appartenance.
 * Une réponse d'erreur annule la transaction ; un refus d'autorisation est ensuite audité à part.
 */
final class EnterOrganization
{
    public function __construct(
        private readonly TenantContext $context,
        private readonly OrganizationAccess $access,
        private readonly Audit $audit,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        $userId = (string) ($request->user()?->getAuthIdentifier() ?? throw new AuthenticationException);
        $organizationId = (string) $request->route('org');
        try {
            return $this->context->resolve(
                'app.user_id', $userId,
                function () use ($userId, $organizationId): ?string {
                    $membership = DB::selectOne(
                        'SELECT m.role, o.status FROM memberships m JOIN organizations o ON o.id = m.organization_id WHERE m.user_id = ? AND m.organization_id = ?',
                        [$userId, $organizationId],
                    );
                    if ($membership === null) {
                        return null;
                    }
                    if ($membership->status !== 'active') {
                        throw new Problem(403, 'ORGANIZATION_SUSPENDED', 'Organisation suspendue');
                    }
                    $this->access->grant(Role::from($membership->role));

                    return $organizationId;
                },
                function () use ($request, $next): Response {
                    $response = $next($request);
                    if ($response->getStatusCode() >= 400) {
                        throw new RollbackResponse($response);
                    }

                    return $response;
                },
                fn () => throw Problem::notFound(),
            );
        } catch (RollbackResponse $rollback) {
            if ($rollback->response->getStatusCode() === 403) {
                $this->context->run($organizationId, fn () => $this->audit->user((string) $request->route()?->getName(), 'route', null, outcome: 'denied'));
            }

            return $rollback->response;
        }
    }
}
