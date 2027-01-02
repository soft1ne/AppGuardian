<?php

declare(strict_types=1);

namespace App\Domain\Ci;

use App\Domain\Agents\AgentPool;
use App\Domain\Applications\Application;
use App\Domain\Audit\Audit;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Crypto\OpaqueToken;
use App\Support\Problem;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Jetons de CI (ADR-034). Seule l'empreinte est stockée ; la valeur n'est montrée qu'à la création. */
final class MachineTokens
{
    public function __construct(private readonly TenantContext $context, private readonly Audit $audit) {}

    /**
     * @param  list<string>  $abilities
     * @return array{id: string, token: string}
     */
    public function issue(string $name, string $applicationId, string $poolId, array $abilities, int $days): array
    {
        $application = Application::query()->find($applicationId) ?? throw Problem::invalid(['application_id' => ['application inconnue']]);
        if ($application->archived_at !== null) {
            throw Problem::conflict('APPLICATION_ARCHIVED', 'Application archivée');
        }
        if (! AgentPool::query()->whereKey($poolId)->exists()) {
            throw Problem::invalid(['pool_id' => ['pool inconnu']]);
        }
        $token = OpaqueToken::generate('gci');
        DB::insert(
            'INSERT INTO machine_tokens (id, organization_id, application_id, pool_id, name, token_hash, abilities, expires_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, clock_timestamp() + make_interval(days => ?), ?)',
            [$id = (string) Str::uuid7(), $this->context->id(), $applicationId, $poolId, $name, $token->hash, json_encode($abilities, JSON_THROW_ON_ERROR), $days, Auth::id()],
        );
        $this->audit->user('machine_tokens.created', 'machine_token', $id, ['application_id' => $applicationId, 'abilities' => implode(',', $abilities)]);

        return ['id' => $id, 'token' => $token->plain];
    }

    public function revoke(string $id, string $reason): void
    {
        MachineToken::query()->findOrFail($id);
        if (DB::update('UPDATE machine_tokens SET revoked_at = clock_timestamp() WHERE id = ? AND revoked_at IS NULL', [$id]) === 1) {
            $this->audit->user('machine_tokens.revoked', 'machine_token', $id, ['reason' => $reason]);
        }
    }

    public function authenticate(#[\SensitiveParameter] string $plain): MachineIdentity
    {
        $hash = OpaqueToken::hash($plain);
        $denied = fn () => throw new Problem(401, 'UNAUTHENTICATED', 'Jeton de CI invalide, expiré ou révoqué');

        return $this->context->resolve(
            'app.credential_hash', $hash,
            fn () => DB::selectOne('SELECT organization_id FROM machine_tokens WHERE token_hash = ?', [$hash])?->organization_id,
            function () use ($hash, $denied): MachineIdentity {
                $row = DB::selectOne(
                    "UPDATE machine_tokens t SET last_used_at = clock_timestamp() FROM applications a, organizations o
                     WHERE t.token_hash = ? AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp() AND a.organization_id = t.organization_id AND a.id = t.application_id AND a.archived_at IS NULL
                       AND o.id = t.organization_id AND o.status = 'active' RETURNING t.id, t.organization_id, t.application_id, t.pool_id, t.abilities", [$hash]) ?? $denied();

                return new MachineIdentity($row->organization_id, $row->id, $row->application_id, $row->pool_id, json_decode($row->abilities, true));
            },
            $denied,
        );
    }

    /** Revérifie le jeton dans la transaction de l'écriture : une révocation prend effet tout de suite. */
    public function assertActive(MachineIdentity $identity): void
    {
        if (DB::selectOne('SELECT 1 FROM machine_tokens WHERE id = ? AND revoked_at IS NULL AND expires_at > clock_timestamp() FOR SHARE', [$identity->tokenId]) === null) {
            throw new Problem(401, 'UNAUTHENTICATED', 'Jeton de CI invalide, expiré ou révoqué');
        }
    }
}
