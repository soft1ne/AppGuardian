<?php

declare(strict_types=1);

namespace App\Domain\Agents;

use App\Domain\Audit\Audit;
use App\Domain\Entitlements\EntitlementGate;
use App\Domain\Entitlements\Limit;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Crypto\OpaqueToken;
use App\Support\Problem;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Cycle de vie des identités machine : enrollment à usage unique, rotation, révocation. */
final class Enrollment
{
    public const int PROTOCOL_VERSION = 1;

    public function __construct(private readonly TenantContext $context, private readonly Audit $audit, private readonly EntitlementGate $entitlements) {}

    /** @return array{id: string, pool_id: string, name_hint: ?string, token: ?string, expires_at: string} */
    public function issueToken(string $poolId, int $expiresIn, ?string $nameHint): array
    {
        AgentPool::query()->findOrFail($poolId);
        $token = OpaqueToken::generate('enr');
        $row = DB::selectOne(
            'INSERT INTO enrollment_tokens (id, organization_id, pool_id, token_hash, name_hint, expires_at, created_by)
             VALUES (?, ?, ?, ?, ?, clock_timestamp() + make_interval(secs => ?), ?) RETURNING id, expires_at',
            [(string) Str::uuid7(), $this->context->id(), $poolId, $token->hash, $nameHint, $expiresIn, Auth::id()],
        );
        $this->audit->user('agents.enrollment_token.issued', 'enrollment_token', $row->id, ['pool_id' => $poolId]);

        return ['id' => $row->id, 'pool_id' => $poolId, 'name_hint' => $nameHint, 'token' => $token->plain, 'expires_at' => $row->expires_at];
    }

    /** Appelé dans le contexte du tenant. */
    public function revokeToken(string $tokenId, string $reason): void
    {
        $token = DB::selectOne('SELECT used_at, revoked_at FROM enrollment_tokens WHERE id = ? FOR UPDATE', [$tokenId]) ?? throw Problem::notFound();
        if ($token->used_at !== null || $token->revoked_at !== null) {
            return;
        }
        DB::update('UPDATE enrollment_tokens SET revoked_at = clock_timestamp() WHERE id = ?', [$tokenId]);
        $this->audit->user('agents.enrollment_token.revoked', 'enrollment_token', $tokenId, ['reason' => $reason]);
    }

    /**
     * @param  list<string>  $capabilities
     * @return array{agent_id: string, pool_id: string, token: string, expires_at: string}
     */
    public function enroll(#[\SensitiveParameter] string $plain, string $name, int $protocol, string $version, array $capabilities): array
    {
        if ($protocol !== self::PROTOCOL_VERSION) {
            throw Problem::conflict('PROTOCOL_UNSUPPORTED', 'Version de protocole non prise en charge');
        }
        $hash = OpaqueToken::hash($plain);
        $denied = fn () => throw new Problem(401, 'ENROLLMENT_INVALID', 'Jeton d\'enrollment invalide, expiré ou déjà utilisé');

        return $this->context->resolve(
            'app.credential_hash', $hash,
            fn () => DB::selectOne('SELECT organization_id FROM enrollment_tokens WHERE token_hash = ?', [$hash])?->organization_id,
            function () use ($hash, $name, $protocol, $version, $capabilities, $denied): array {
                // Consommation atomique : la seconde requête attend le verrou puis voit used_at renseigné.
                $token = DB::selectOne(
                    "UPDATE enrollment_tokens t SET used_at = clock_timestamp()
                     FROM agent_pools p, organizations o
                     WHERE t.token_hash = ? AND t.used_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp()
                       AND p.organization_id = t.organization_id AND p.id = t.pool_id AND p.enabled
                       AND o.id = t.organization_id AND o.status = 'active'
                     RETURNING t.id, t.pool_id",
                    [$hash],
                ) ?? $denied();
                $this->entitlements->room(Limit::Agents, fn (): int => Agent::query()->where('status', 'active')->count());
                $agent = Agent::create([
                    'pool_id' => $token->pool_id, 'name' => $name, 'version' => $version, 'protocol_version' => $protocol,
                    'capabilities' => $capabilities, 'effective_capacity' => (int) config('guardian.agents.default_capacity'),
                ]);
                $credential = $this->issueCredential($agent->id);
                $this->audit->agent($agent->id, 'agents.enrolled', 'agent', $agent->id, ['pool_id' => $token->pool_id, 'enrollment_token_id' => $token->id]);

                return ['agent_id' => $agent->id, 'pool_id' => $token->pool_id] + $credential;
            },
            $denied,
        );
    }

    public function authenticate(#[\SensitiveParameter] string $plain): AgentIdentity
    {
        $hash = OpaqueToken::hash($plain);
        $denied = fn () => throw new Problem(401, 'UNAUTHENTICATED', 'Jeton agent invalide, expiré ou révoqué');

        return $this->context->resolve(
            'app.credential_hash', $hash,
            fn () => DB::selectOne('SELECT organization_id FROM agent_credentials WHERE token_hash = ?', [$hash])?->organization_id,
            function () use ($hash, $denied): AgentIdentity {
                $row = DB::selectOne(
                    "SELECT c.id, c.organization_id, c.agent_id, a.pool_id FROM agent_credentials c
                     JOIN agents a ON a.organization_id = c.organization_id AND a.id = c.agent_id AND a.status = 'active'
                     JOIN organizations o ON o.id = c.organization_id AND o.status = 'active'
                     WHERE c.token_hash = ? AND c.revoked_at IS NULL AND c.expires_at > clock_timestamp()",
                    [$hash],
                ) ?? $denied();

                return new AgentIdentity($row->organization_id, $row->agent_id, $row->pool_id, $row->id);
            },
            $denied,
        );
    }

    /** @return array{token: string, expires_at: string} */
    public function rotate(AgentIdentity $identity): array
    {
        return $this->context->run($identity->organizationId, function () use ($identity): array {
            // Verrou exclusif : deux rotations simultanées ne laissent qu'un seul successeur.
            $this->assertActive($identity, forUpdate: true);
            // Un remplaçant déjà émis mais non confirmé (réponse perdue) est révoqué.
            DB::update(
                'UPDATE agent_credentials SET revoked_at = clock_timestamp() WHERE agent_id = ? AND id <> ? AND revoked_at IS NULL',
                [$identity->agentId, $identity->credentialId],
            );
            DB::update(
                'UPDATE agent_credentials SET expires_at = LEAST(expires_at, clock_timestamp() + make_interval(secs => ?)) WHERE id = ?',
                [(int) config('guardian.agents.rotation_grace'), $identity->credentialId],
            );
            $credential = $this->issueCredential($identity->agentId);
            $this->audit->agent($identity->agentId, 'agents.token_rotated', 'agent', $identity->agentId);

            return $credential;
        });
    }

    /** Appelé dans le contexte du tenant. Les baux en cours expirent : tout appel suivant reçoit 401. */
    public function revoke(string $agentId, string $reason): void
    {
        $agent = Agent::query()->lockForUpdate()->findOrFail($agentId);
        if ($agent->getAttribute('status') === 'revoked') {
            return;
        }
        $agent->update(['status' => 'revoked', 'revoked_at' => now()]);
        DB::update('UPDATE agent_credentials SET revoked_at = clock_timestamp() WHERE agent_id = ? AND revoked_at IS NULL', [$agentId]);
        $this->audit->user('agents.revoked', 'agent', $agentId, ['reason' => $reason]);
    }

    /**
     * @param  list<string>  $capabilities
     * @return array{server_time: string, desired_state: string, current_bundle: null, token_expires_at: string}
     */
    public function heartbeat(AgentIdentity $identity, string $version, array $capabilities, int $capacity, ?string $bundle = null, ?string $knowledgeAt = null): array
    {
        return $this->context->run($identity->organizationId, function () use ($identity, $version, $capabilities, $capacity, $bundle, $knowledgeAt): array {
            $this->assertActive($identity, forUpdate: true);
            // Une base datée du futur déclencherait des recalculs sans fin : elle est ignorée.
            // La capacité déclarée ne peut que réduire celle décidée par le serveur.
            $row = DB::selectOne(
                "UPDATE agents a SET last_seen_at = clock_timestamp(), version = ?, capabilities = ?::jsonb, effective_capacity = LEAST(?::int, ?::int),
                    knowledge_bundle_id = k.bundle, knowledge_at = k.at, updated_at = clock_timestamp()
                 FROM agent_pools p, (SELECT CASE WHEN n.at <= clock_timestamp() + interval '1 day' THEN n.bundle END AS bundle, CASE WHEN n.at <= clock_timestamp() + interval '1 day' THEN n.at END AS at
                    FROM (SELECT ?::text AS bundle, ?::timestamptz AS at) n) k
                 WHERE a.id = ? AND p.organization_id = a.organization_id AND p.id = a.pool_id
                 RETURNING clock_timestamp() AS server_time, p.enabled",
                [$version, json_encode($capabilities, JSON_THROW_ON_ERROR), $capacity, (int) config('guardian.agents.default_capacity'), $bundle, $knowledgeAt, $identity->agentId],
            );
            $credential = DB::selectOne('UPDATE agent_credentials SET last_used_at = clock_timestamp() WHERE id = ? RETURNING expires_at', [$identity->credentialId]);

            return [
                'server_time' => $row->server_time,
                'desired_state' => $row->enabled ? 'active' : 'paused',
                'current_bundle' => null,
                'token_expires_at' => $credential->expires_at,
            ];
        });
    }

    /** Revérifie l'agent sous verrou dans la transaction courante (ordre : pool → agent → job → attempt). */
    public function assertActive(AgentIdentity $identity, bool $forUpdate = false): void
    {
        $row = DB::selectOne(
            'SELECT status FROM agents WHERE id = ? AND pool_id = ? '.($forUpdate ? 'FOR UPDATE' : 'FOR SHARE'),
            [$identity->agentId, $identity->poolId],
        );
        // Seconde requête volontaire : elle voit une révocation validée pendant l'attente du verrou.
        $valid = DB::selectOne('SELECT 1 FROM agent_credentials WHERE id = ? AND agent_id = ? AND revoked_at IS NULL AND expires_at > clock_timestamp()', [$identity->credentialId, $identity->agentId]);
        if ($row?->status !== 'active' || $valid === null) {
            throw new Problem(401, 'UNAUTHENTICATED', 'Jeton agent invalide, expiré ou révoqué');
        }
    }

    /** @return array{token: string, expires_at: string} */
    private function issueCredential(string $agentId): array
    {
        $token = OpaqueToken::generate('agt');
        $row = DB::selectOne(
            'INSERT INTO agent_credentials (id, organization_id, agent_id, token_hash, expires_at)
             VALUES (?, ?, ?, ?, clock_timestamp() + make_interval(days => ?)) RETURNING expires_at',
            [(string) Str::uuid7(), $this->context->id(), $agentId, $token->hash, (int) config('guardian.agents.token_ttl_days')],
        );

        return ['token' => $token->plain, 'expires_at' => $row->expires_at];
    }
}
