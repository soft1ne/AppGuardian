<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use App\Domain\Agents\AgentPool;
use App\Domain\Audit\Audit;
use App\Domain\Jobs\JobFactory;
use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Connexions Git. Le serveur n'en connaît que la description : adresse réelle, jeton et dépôts autorisés sont dans la
 * configuration locale de l'agent, qui a toujours le dernier mot (ADR-025).
 */
final class ConnectionRegistry
{
    public function __construct(private readonly TenantContext $context, private readonly JobFactory $jobs, private readonly Audit $audit) {}

    public static function capability(string $connectionId): string
    {
        return "connection.{$connectionId}";
    }

    public function declare(string $name, string $poolId, string $type, string $baseUrl): Connection
    {
        $pool = AgentPool::query()->find($poolId) ?? throw Problem::invalid(['pool_id' => ['pool inconnu']]);
        $missing = array_diff(['connection.verify', 'repository.scan'], $pool->getAttribute('allowed_job_types'));
        if ($missing !== []) {
            throw Problem::invalid(['pool_id' => ['le pool n\'autorise pas : '.implode(', ', $missing)]], 'JOB_TYPE_FORBIDDEN');
        }
        $connection = Connection::create([
            'name' => $name, 'pool_id' => $poolId, 'zone_id' => $pool->getAttribute('zone_id'), 'type' => $type, 'base_url' => $baseUrl, 'created_by' => Auth::id(),
        ]);
        $this->audit->user('connections.created', 'connection', $connection->id, ['pool_id' => $poolId, 'host' => self::host($baseUrl)]);

        return $connection;
    }

    /** Une vérification déjà en cours est réutilisée. */
    public function verify(Connection $connection): void
    {
        $active = DB::table('jobs')->where('id', $connection->getAttribute('last_job_id'))->whereNotIn('status', ['succeeded', 'failed', 'cancelled'])->exists();
        if ($active) {
            return;
        }
        $job = $this->jobs->create($connection->getAttribute('pool_id'), 'connection.verify', (object) ['connection_id' => $connection->id], capability: self::capability($connection->id));
        $connection->update(['last_job_id' => $job]);
        $this->audit->user('connections.verify_requested', 'connection', $connection->id, ['job_id' => $job]);
    }

    /** Effet de connection.verify. Un résultat dépassé par une demande plus récente est ignoré. */
    public function verified(string $jobId, ?string $errorCode): void
    {
        $connection = DB::selectOne('SELECT id, type, base_url FROM connections WHERE last_job_id = ? FOR UPDATE', [$jobId]);
        if ($connection === null) {
            return;
        }
        $attempt = DB::selectOne("SELECT result, finished_at FROM job_attempts WHERE job_id = ? AND status = 'succeeded'", [$jobId]);
        if ($errorCode === null) {
            $result = json_decode($attempt->result ?? 'null');
            // L'agent a interrogé un autre hôte que celui déclaré ici : les deux configurations ne décrivent pas la même connexion.
            $errorCode = ($result->host ?? null) === self::host($connection->base_url) && $result->provider === $connection->type ? null : 'HOST_MISMATCH';
        }
        if ($errorCode !== null) {
            // Les dépôts connus restent affichés ; l'échec est visible et la date de dernière vérification réussie ne bouge pas.
            DB::update("UPDATE connections SET status = 'failed', error_code = ?, updated_at = clock_timestamp() WHERE id = ?", [$errorCode, $connection->id]);
        } else {
            DB::update(
                "UPDATE connections SET status = 'verified', error_code = NULL, verification = ?::jsonb - 'schema_version' - 'provider', last_verified_at = ?, updated_at = clock_timestamp() WHERE id = ?",
                [$attempt->result, $attempt->finished_at, $connection->id],
            );
        }
        $this->audit->system('connections.verified', 'connection', $connection->id, ['error_code' => $errorCode]);
    }

    /** Rattache un dépôt. Seuls ceux que l'agent a déclarés autorisés sont acceptés ; son refus local reste possible ensuite. */
    public function link(string $applicationId, string $connectionId, string $projectKey, string $role, ?string $ref): LinkedResource
    {
        $connection = Connection::query()->lockForUpdate()->find($connectionId) ?? throw Problem::invalid(['connection_id' => ['connexion inconnue']]);
        $verification = json_decode((string) $connection->getAttribute('verification'));
        if ($verification === null) {
            throw Problem::conflict('CONNECTION_NOT_VERIFIED', 'Connexion jamais vérifiée');
        }
        $project = array_find($verification->projects, fn (object $p) => $p->project_key === $projectKey);
        if ($project === null && ! self::covered($projectKey, $verification->patterns)) {
            throw Problem::invalid(['project_key' => ['dépôt absent de la liste autorisée par l\'agent']], 'PROJECT_NOT_ALLOWED');
        }
        $ref ??= isset($project->default_branch) ? "refs/heads/{$project->default_branch}" : 'refs/heads/main';
        if (! preg_match('#^refs/(heads|tags)/[A-Za-z0-9._/-]{1,200}$#D', $ref)) {
            throw Problem::invalid(['default_ref' => ['référence par défaut non prise en charge : précisez-en une']]);
        }
        $resource = LinkedResource::query()->firstOrCreate(
            ['connection_id' => $connectionId, 'type' => 'repository', 'external_key' => $projectKey],
            ['display_name' => $project->path ?? $projectKey, 'default_ref' => $ref],
        );
        if (DB::table('application_resources')->where(['application_id' => $applicationId, 'resource_id' => $resource->id])->exists()) {
            throw Problem::conflict('CONFLICT', 'Dépôt déjà rattaché à cette application');
        }
        DB::table('application_resources')->insert([
            'id' => (string) Str::uuid7(), 'organization_id' => $this->context->id(), 'application_id' => $applicationId, 'resource_id' => $resource->id, 'role' => $role,
        ]);
        $this->audit->user('resources.linked', 'resource', $resource->id, ['application_id' => $applicationId, 'connection_id' => $connectionId]);

        return $resource;
    }

    /** @param list<string> $patterns motifs « groupe/** » déclarés par l'agent */
    private static function covered(string $key, array $patterns): bool
    {
        return ! str_contains($key, '..') && array_any($patterns, fn (string $p) => str_starts_with($key, substr($p, 0, -2)) && strlen($key) > strlen($p) - 2);
    }

    private static function host(string $url): string
    {
        return (string) preg_replace('#^https://#', '', $url);
    }
}
