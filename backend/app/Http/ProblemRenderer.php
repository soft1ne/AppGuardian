<?php

declare(strict_types=1);

namespace App\Http;

use App\Support\Problem;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Auth\AuthenticationException;
use Illuminate\Database\Eloquent\ModelNotFoundException;
use Illuminate\Database\QueryException;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\JsonResponse;
use Illuminate\Session\TokenMismatchException;
use Predis\PredisException;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Throwable;

final class ProblemRenderer
{
    public static function render(Throwable $e): JsonResponse
    {
        return self::from($e)->toResponse();
    }

    private static function from(Throwable $e): Problem
    {
        // Laravel enveloppe certaines exceptions avant le rendu : l'originale porte le sens.
        $previous = $e->getPrevious();
        if ($e instanceof HttpExceptionInterface && $previous instanceof TokenMismatchException) {
            $e = $previous;
        }

        return match (true) {
            $e instanceof Problem => $e,
            $e instanceof TokenMismatchException => new Problem(403, 'CSRF_INVALID', 'Jeton CSRF absent ou invalide'),
            $e instanceof AuthenticationException => new Problem(401, 'UNAUTHENTICATED', 'Authentification requise'),
            $e instanceof AuthorizationException => new Problem(403, 'FORBIDDEN', 'Action non autorisée'),
            $e instanceof ModelNotFoundException => Problem::notFound(),
            $e instanceof UniqueConstraintViolationException => Problem::conflict('CONFLICT', 'Cet objet existe déjà'),
            $e instanceof QueryException && self::isUnavailable($e), $e instanceof PredisException => new Problem(503, 'UNAVAILABLE', 'Service temporairement indisponible'),
            $e instanceof HttpExceptionInterface => self::fromStatus($e->getStatusCode()),
            default => new Problem(500, 'INTERNAL_ERROR', 'Erreur interne'),
        };
    }

    private static function isUnavailable(QueryException $e): bool
    {
        // Classes SQLSTATE : 08 connexion, 53 ressources, 57 intervention, 40 conflit de transaction, 55 verrou.
        return in_array(substr((string) $e->getCode(), 0, 2), ['08', '53', '57', '40', '55'], true) || (string) $e->getCode() === '7';
    }

    private static function fromStatus(int $status): Problem
    {
        return match ($status) {
            400 => new Problem(400, 'BAD_REQUEST', 'Requête mal formée'),
            401 => new Problem(401, 'UNAUTHENTICATED', 'Authentification requise'),
            403 => new Problem(403, 'FORBIDDEN', 'Action non autorisée'),
            404 => Problem::notFound(),
            405 => new Problem(405, 'METHOD_NOT_ALLOWED', 'Méthode non autorisée'),
            413 => new Problem(413, 'PAYLOAD_TOO_LARGE', 'Contenu trop volumineux'),
            429 => new Problem(429, 'RATE_LIMITED', 'Trop de requêtes'),
            503 => new Problem(503, 'UNAVAILABLE', 'Service temporairement indisponible'),
            default => new Problem(500, 'INTERNAL_ERROR', 'Erreur interne'),
        };
    }
}
