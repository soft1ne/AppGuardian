<?php

declare(strict_types=1);

namespace App\Infrastructure\Contracts;

use Opis\JsonSchema\Errors\ErrorFormatter;
use Opis\JsonSchema\Errors\ValidationError;
use Opis\JsonSchema\Validator;
use RuntimeException;

/**
 * Validation par les contrats versionnés : une seule définition pour le serveur, l'agent et l'UI.
 *
 * @phpstan-type Errors array<string, list<string>>
 */
final class Contracts
{
    private const string API = 'https://openapi.appguardian.invalid/openapi.json';

    private const string SCHEMAS = 'https://schemas.appguardian.invalid/';

    private ?object $openapi = null;

    private ?Validator $validator = null;

    public function __construct(private readonly string $path) {}

    /** @return Errors */
    public function validateSchema(string $schema, mixed $document): array
    {
        return $this->validate(self::SCHEMAS.$schema, $document);
    }

    public function operation(string $method, string $uri): ?object
    {
        $path = '/'.preg_replace('#^api/v1/#', '', ltrim($uri, '/'));

        return $this->openapi()->paths->{$path}->{strtolower($method)} ?? null;
    }

    /** @return Errors */
    public function validateBody(string $method, string $uri, mixed $document): array
    {
        return $this->validate(self::API.$this->pointer($method, $uri, 'requestBody'), $document);
    }

    /** @return Errors */
    public function validateResponse(string $method, string $uri, int $status, string $mediaType, mixed $document): array
    {
        $operation = $this->operation($method, $uri);
        $key = isset($operation->responses->{(string) $status}) ? (string) $status : 'default';

        return $this->validate(self::API.$this->pointer($method, $uri, 'responses', $key, mediaType: $mediaType), $document);
    }

    /** @return array<string, object> paramètres de requête (query) par nom */
    public function queryParameters(string $method, string $uri): array
    {
        $found = [];
        foreach ($this->operation($method, $uri)->parameters ?? [] as $parameter) {
            $parameter = $this->dereference($parameter);
            if ($parameter->in === 'query') {
                $found[$parameter->name] = $this->dereference($parameter->schema);
            }
        }

        return $found;
    }

    /** @return Errors */
    public function validateAgainst(object $schema, mixed $value): array
    {
        $result = $this->validator()->validate($value, json_encode($schema, JSON_THROW_ON_ERROR));

        return $this->format($result->error());
    }

    private function pointer(string $method, string $uri, string $section, ?string $status = null, string $mediaType = 'application/json'): string
    {
        $path = '/'.preg_replace('#^api/v1/#', '', ltrim($uri, '/'));
        $node = $this->operation($method, $uri) ?? throw new RuntimeException("Opération absente du contrat : {$method} {$path}");
        $segments = ['paths', $path, strtolower($method), $section];
        $node = $node->{$section} ?? throw new RuntimeException("Section absente du contrat : {$section}");
        if ($status !== null) {
            $node = $node->{$status} ?? throw new RuntimeException("Réponse {$status} absente du contrat : {$method} {$path}");
            $segments[] = $status;
        }
        if (isset($node->{'$ref'})) {
            $segments = explode('/', substr($node->{'$ref'}, 2));
            $node = $this->dereference($node);
        }
        if (! isset($node->content->{$mediaType})) {
            throw new RuntimeException("Type {$mediaType} absent du contrat : {$method} {$path} {$status}");
        }
        array_push($segments, 'content', $mediaType, 'schema');

        return '#/'.implode('/', array_map(fn (string $s) => rawurlencode(str_replace(['~', '/'], ['~0', '~1'], $s)), $segments));
    }

    private function dereference(object $node): object
    {
        while (isset($node->{'$ref'})) {
            $target = $this->openapi();
            foreach (explode('/', substr($node->{'$ref'}, 2)) as $segment) {
                $target = $target->{str_replace(['~1', '~0'], ['/', '~'], $segment)};
            }
            $node = $target;
        }

        return $node;
    }

    /** @return Errors */
    private function validate(string $uri, mixed $document): array
    {
        return $this->format($this->validator()->validate($document, $uri)->error());
    }

    /** @return Errors */
    private function format(?ValidationError $error): array
    {
        if ($error === null) {
            return [];
        }
        $errors = [];
        // Les messages décrivent la règle violée, jamais la valeur reçue.
        foreach ((new ErrorFormatter)->formatFlat($error, fn (ValidationError $e) => [$e->data()->fullPath(), $e->keyword()]) as [$path, $keyword]) {
            $errors[$path === [] ? 'body' : implode('.', $path)][] = "règle « {$keyword} » non respectée";
        }

        return $errors;
    }

    private function validator(): Validator
    {
        if ($this->validator === null) {
            $this->validator = new Validator(max_errors: 20, stop_at_first_error: false);
            $resolver = $this->validator->resolver() ?? throw new RuntimeException('Résolveur de schémas indisponible.');
            $resolver->registerPrefix(self::SCHEMAS, $this->path.'/schemas');
            $resolver->registerRaw($this->openapi(), self::API);
        }

        return $this->validator;
    }

    private function openapi(): object
    {
        return $this->openapi ??= json_decode((string) file_get_contents($this->path.'/dist/openapi.json'), false, 512, JSON_THROW_ON_ERROR);
    }
}
