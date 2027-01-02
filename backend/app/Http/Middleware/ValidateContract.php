<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use App\Infrastructure\Contracts\Contracts;
use App\Support\Problem;
use Closure;
use Illuminate\Http\Request;
use JsonException;
use Symfony\Component\HttpFoundation\Response;

/**
 * Valide corps et query string par le contrat OpenAPI avant tout traitement métier.
 * Le corps décodé (objets préservés) est exposé par l'attribut « contract.body ».
 */
final class ValidateContract
{
    public function __construct(private readonly Contracts $contracts) {}

    public function handle(Request $request, Closure $next): Response
    {
        $uri = (string) $request->route()?->uri();
        $operation = $this->contracts->operation($request->method(), $uri);
        $content = $operation->requestBody->content ?? null;
        if (isset($operation->requestBody) && ($content === null || isset($content->{'application/json'}))) {
            $request->attributes->set('contract.body', $this->body($request, $uri));
        } elseif (! isset($operation->requestBody) && ! $request->isMethodSafe() && ! in_array($request->getContent(), ['', '{}', '[]'], true)) {
            throw new Problem(400, 'UNEXPECTED_BODY', 'Cette route n\'accepte pas de corps');
        }
        $this->query($request, $uri);

        return $next($request);
    }

    private function body(Request $request, string $uri): object
    {
        if (strtolower(trim(explode(';', (string) $request->header('Content-Type'))[0])) !== 'application/json') {
            throw new Problem(415, 'UNSUPPORTED_MEDIA_TYPE', 'application/json attendu');
        }
        try {
            $body = json_decode($request->getContent(), false, 64, JSON_THROW_ON_ERROR | JSON_BIGINT_AS_STRING);
        } catch (JsonException) {
            throw new Problem(400, 'INVALID_JSON', 'Corps JSON invalide');
        }
        $errors = $this->contracts->validateBody($request->method(), $uri, $body);
        if ($errors !== [] || ! is_object($body)) {
            throw Problem::invalid($errors);
        }

        return $body;
    }

    private function query(Request $request, string $uri): void
    {
        $parameters = $this->contracts->queryParameters($request->method(), $uri);
        $errors = [];
        foreach ($request->query() as $name => $value) {
            $schema = $parameters[$name] ?? null;
            if ($schema === null || ! is_string($value)) {
                $errors[(string) $name] = ['paramètre inconnu ou invalide'];

                continue;
            }
            $typed = ($schema->type ?? null) === 'integer' && preg_match('/^\d{1,9}$/', $value) ? (int) $value : $value;
            $found = $this->contracts->validateAgainst($schema, $typed);
            if ($found !== []) {
                $errors[$name] = array_merge(...array_values($found));
            }
        }
        if ($errors !== []) {
            throw Problem::invalid($errors);
        }
    }
}
