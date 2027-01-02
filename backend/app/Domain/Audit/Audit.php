<?php

declare(strict_types=1);

namespace App\Domain\Audit;

use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Context;

/**
 * Journal append-only. S'écrit dans la transaction de l'action : pas d'action sans trace, ni l'inverse.
 * Les métadonnées ne contiennent ni secret, ni jeton, ni texte libre provenant d'un agent.
 */
final class Audit
{
    /** @param array<string, scalar|null> $metadata */
    public function user(string $action, string $type, ?string $id, array $metadata = [], string $outcome = 'success'): void
    {
        // Une commande d'exploitation n'a pas d'utilisateur : l'acteur est alors le système.
        $actor = Auth::id();
        $this->write($actor === null ? 'system' : 'user', $actor === null ? null : (string) $actor, $action, $type, $id, $outcome, $metadata);
    }

    /** @param array<string, scalar|null> $metadata */
    public function agent(string $agentId, string $action, string $type, ?string $id, array $metadata = []): void
    {
        $this->write('agent', $agentId, $action, $type, $id, 'success', $metadata);
    }

    /** @param array<string, scalar|null> $metadata */
    public function machine(string $tokenId, string $action, string $type, ?string $id, array $metadata = []): void
    {
        $this->write('machine', $tokenId, $action, $type, $id, 'success', $metadata);
    }

    /** @param array<string, scalar|null> $metadata */
    public function system(string $action, string $type, ?string $id, array $metadata = []): void
    {
        $this->write('system', null, $action, $type, $id, 'success', $metadata);
    }

    /** @param array<string, scalar|null> $metadata */
    private function write(string $actor, ?string $actorId, string $action, string $type, ?string $id, string $outcome, array $metadata): void
    {
        AuditLog::create([
            'actor_type' => $actor, 'actor_id' => $actorId, 'action' => $action, 'resource_type' => $type, 'resource_id' => $id,
            'outcome' => $outcome, 'request_id' => Context::get('request_id'), 'metadata' => json_encode((object) $metadata, JSON_THROW_ON_ERROR),
        ]);
    }
}
