<?php

declare(strict_types=1);

namespace App\Domain\Ci;

use App\Domain\Audit\Audit;
use App\Domain\Evaluation\EvaluationLauncher;
use App\Domain\Maintenance\Refresh;
use App\Domain\Storage\Retention;
use App\Domain\Storage\StorageQuota;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Storage\ArtifactStorage;
use App\Support\Problem;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Throwable;

/** Réception d'une SBOM de CI (ADR-034). Le serveur mesure et range les octets ; il ne les interprète jamais. */
final class SbomImport
{
    private const int MAX_PENDING = 20;

    public function __construct(
        private readonly TenantContext $context,
        private readonly MachineTokens $tokens,
        private readonly ArtifactStorage $storage,
        private readonly StorageQuota $quota,
        private readonly Retention $retention,
        private readonly EvaluationLauncher $launcher,
        private readonly Refresh $refresh,
        private readonly Audit $audit,
    ) {}

    /**
     * @param  array{image: string, digest: string, commit: ?string, pipeline: ?string, sha256: string, size: int}  $d
     * @param  resource  $stream
     * @return array{id: string, created: bool}
     */
    public function receive(MachineIdentity $machine, array $d, $stream): array
    {
        if ($d['size'] > (int) config('guardian.jobs.limits.max_artifact_bytes')) {
            throw new Problem(413, 'PAYLOAD_TOO_LARGE', 'Contenu trop volumineux');
        }
        $digest = substr($d['digest'], 7);
        $staged = $this->context->run($machine->organizationId, fn (): array => $this->stage($machine, $d, $digest));
        if (isset($staged['existing'])) {
            return ['id' => $staged['existing'], 'created' => false];
        }
        try {
            $written = $this->storage->write($staged['object_key'], $stream, $d['size']);
            if ($written['size'] !== $d['size'] || ! hash_equals($d['sha256'], $written['sha256'])) {
                throw Problem::invalid(['X-Content-SHA256' => ['contenu non conforme à la taille ou à l\'empreinte annoncée']], 'DIGEST_MISMATCH');
            }
            $winner = $this->context->run($machine->organizationId, fn (): string => $this->publish($machine, $staged, $d, $digest));
        } catch (Throwable $e) {
            $this->discard($machine->organizationId, $staged);
            throw $e;
        }
        if ($winner !== $staged['id']) {
            $this->discard($machine->organizationId, $staged);
        }

        return ['id' => $winner, 'created' => $winner === $staged['id']];
    }

    /**
     * @param  array<string, mixed>  $d
     * @return array{existing: string}|array{id: string, artifact_id: string, resource_id: string, object_key: string}
     */
    private function stage(MachineIdentity $machine, array $d, string $digest): array
    {
        $this->tokens->assertActive($machine);
        $organizationId = $this->context->id();
        DB::insert(
            "INSERT INTO resources (id, organization_id, type, application_id, pool_id, external_key, display_name, default_ref) VALUES (?, ?, 'image', ?, ?, ?, ?, 'refs/heads/none')
             ON CONFLICT (organization_id, application_id, external_key) WHERE type = 'image' DO UPDATE SET pool_id = EXCLUDED.pool_id, updated_at = clock_timestamp()",
            [(string) Str::uuid7(), $organizationId, $machine->applicationId, $machine->poolId, $d['image'], $d['image']],
        );
        $resource = DB::selectOne("SELECT id FROM resources WHERE type = 'image' AND application_id = ? AND external_key = ?", [$machine->applicationId, $d['image']])->id;
        $existing = $this->find($resource, $digest, $d['sha256']);
        if ($existing !== null) {
            return ['existing' => $existing];
        }
        $waiting = DB::selectOne("SELECT count(*) AS n FROM evidence_imports WHERE application_id = ? AND (status = 'received' OR (status = 'receiving' AND received_at > clock_timestamp() - interval '1 hour'))", [$machine->applicationId])->n;
        if ($waiting >= self::MAX_PENDING) {
            throw new Problem(429, 'TOO_MANY_IMPORTS', 'Trop d\'imports attendent leur lecture par un agent');
        }
        $id = (string) Str::uuid7();
        DB::insert(
            'INSERT INTO evidence_imports (id, organization_id, application_id, resource_id, machine_token_id, digest, commit, pipeline, sha256, size_bytes) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$id, $organizationId, $machine->applicationId, $resource, $machine->tokenId, $digest, $d['commit'], $d['pipeline'], $d['sha256'], $d['size']],
        );
        $this->quota->reserve($d['size']);
        $key = "org/{$organizationId}/imports/{$id}/".bin2hex(random_bytes(16));
        DB::insert(
            "INSERT INTO artifacts (id, organization_id, import_id, artifact_key, kind, object_key, size_bytes, sha256, media_type, expires_at)
             VALUES (?, ?, ?, 'sbom.cdx.json', 'sbom', ?, ?, ?, 'application/octet-stream', clock_timestamp() + make_interval(hours => ?))",
            [$artifact = (string) Str::uuid7(), $organizationId, $id, $key, $d['size'], $d['sha256'], (int) config('guardian.retention.staging_hours')],
        );

        return ['id' => $id, 'artifact_id' => $artifact, 'resource_id' => $resource, 'object_key' => $key];
    }

    /**
     * @param  array{id: string, artifact_id: string, resource_id: string, object_key: string}  $staged
     * @param  array<string, mixed>  $d
     */
    private function publish(MachineIdentity $machine, array $staged, array $d, string $digest): string
    {
        $this->tokens->assertActive($machine);
        DB::select("SELECT pg_advisory_xact_lock(hashtextextended('import:' || ?, 0))", [$staged['resource_id']]);
        $winner = $this->find($staged['resource_id'], $digest, $d['sha256']);
        if ($winner !== null) {
            return $winner; // le même envoi, en parallèle, a abouti le premier
        }
        // La purge a pu passer pendant la réception.
        if (DB::update("UPDATE artifacts SET state = 'ready', expires_at = clock_timestamp() + make_interval(days => ?) WHERE id = ? AND state = 'staged'", [$this->retention->settings()['evidence_days'], $staged['artifact_id']]) !== 1) {
            throw Problem::conflict('IMPORT_EXPIRED', 'Import interrompu : recommencez l\'envoi');
        }
        DB::insert(
            "INSERT INTO snapshots (id, organization_id, resource_id, scope, immutable_ref, content_hash, captured_at, import_id, coverage) VALUES (?, ?, ?, 'artifact', ?, ?, clock_timestamp(), ?, '{\"status\":\"imported\"}')",
            [$snapshot = (string) Str::uuid7(), $this->context->id(), $staged['resource_id'], $digest, $d['sha256'], $staged['id']],
        );
        DB::update("UPDATE evidence_imports SET status = 'received', snapshot_id = ?, updated_at = clock_timestamp() WHERE id = ?", [$snapshot, $staged['id']]);
        $this->audit->machine($machine->tokenId, 'imports.received', 'evidence_import', $staged['id'], ['application_id' => $machine->applicationId, 'sha256' => $d['sha256']]);
        $this->launcher->launch($snapshot, 'import');
        $this->refresh->mark($machine->applicationId);

        return $staged['id'];
    }

    /** Un import refusé peut être renvoyé : il retrouve le même refus. */
    private function find(string $resourceId, string $digest, string $sha256): ?string
    {
        return DB::selectOne("SELECT id FROM evidence_imports WHERE resource_id = ? AND digest = ? AND sha256 = ? AND status <> 'receiving'", [$resourceId, $digest, $sha256])?->id;
    }

    /** @param array{artifact_id: string, object_key: string} $staged */
    private function discard(string $organizationId, array $staged): void
    {
        try {
            $this->context->run($organizationId, function () use ($staged): void {
                $row = DB::selectOne("SELECT size_bytes FROM artifacts WHERE id = ? AND state = 'staged' FOR UPDATE", [$staged['artifact_id']]);
                if ($row !== null) {
                    $this->storage->delete($staged['object_key']);
                    DB::update("UPDATE artifacts SET state = 'expired' WHERE id = ?", [$staged['artifact_id']]);
                    $this->quota->release((int) $row->size_bytes);
                }
            });
        } catch (Throwable $e) {
            Log::warning('import_discard_failed', ['exception' => $e::class]);
        }
    }
}
