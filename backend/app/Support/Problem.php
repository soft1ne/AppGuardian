<?php

declare(strict_types=1);

namespace App\Support;

use Illuminate\Http\JsonResponse;
use Illuminate\Support\Facades\Context;
use RuntimeException;

/** Erreur RFC 9457 à code stable. Le détail est toujours un texte rédigé par nous. */
final class Problem extends RuntimeException
{
    /** @param array<string, list<string>> $errors */
    public function __construct(
        public readonly int $status,
        public readonly string $problemCode,
        public readonly string $title,
        public readonly ?string $detail = null,
        public readonly array $errors = [],
        public readonly ?int $retryAfter = null,
    ) {
        parent::__construct($problemCode);
    }

    public static function notFound(): self
    {
        return new self(404, 'NOT_FOUND', 'Ressource introuvable');
    }

    public static function conflict(string $code, string $title, ?string $detail = null): self
    {
        return new self(409, $code, $title, $detail);
    }

    /** @param array<string, list<string>> $errors */
    public static function invalid(array $errors, string $code = 'VALIDATION_FAILED'): self
    {
        return new self(422, $code, 'Requête invalide', null, $errors);
    }

    public function toResponse(): JsonResponse
    {
        $body = [
            'type' => 'urn:appguardian:problem:'.str_replace('_', '-', strtolower($this->problemCode)),
            'title' => $this->title,
            'status' => $this->status,
            'code' => $this->problemCode,
            'request_id' => Context::get('request_id'),
        ];
        if ($this->detail !== null) {
            $body['detail'] = $this->detail;
        }
        if ($this->errors !== []) {
            $body['errors'] = $this->errors;
        }

        return new JsonResponse($body, $this->status, ['Content-Type' => 'application/problem+json'] + ($this->retryAfter === null ? [] : ['Retry-After' => (string) $this->retryAfter]));
    }
}
