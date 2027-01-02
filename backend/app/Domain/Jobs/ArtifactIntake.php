<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Storage\StorageQuota;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use App\Infrastructure\Storage\ArtifactStorage;
use App\Support\Problem;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Throwable;

/** Réception d'artefacts : bail vérifié avant réception, puis de nouveau avant publication. */
final class ArtifactIntake
{
    private const int MAX_PER_ATTEMPT = 64;

    public function __construct(
        private readonly TenantContext $context,
        private readonly TenantDirectory $tenants,
        private readonly LeaseGuard $guard,
        private readonly ArtifactStorage $storage,
        private readonly StorageQuota $quota,
    ) {}

    /**
     * @param  resource  $stream
     * @return array{created: bool, artifact_id: string, sha256: string, size_bytes: int}
     */
    public function store(LeaseProof $proof, string $key, string $sha256, int $size, $stream): array
    {
        $max = (int) config('guardian.jobs.limits.max_artifact_bytes');
        if ($size > $max) {
            throw new Problem(413, 'PAYLOAD_TOO_LARGE', 'Contenu trop volumineux');
        }
        $organizationId = $proof->identity->organizationId;
        $staged = $this->context->run($organizationId, fn () => $this->stage($proof, $key, $sha256, $size));
        if (! $staged['created']) {
            return $staged;
        }
        try {
            $written = $this->storage->write($staged['object_key'], $stream, $size);
            if ($written['size'] !== $size || ! hash_equals($sha256, $written['sha256'])) {
                throw Problem::invalid(['X-Content-SHA256' => ['contenu non conforme à la taille ou à l\'empreinte annoncée']], 'DIGEST_MISMATCH');
            }
            $published = $this->publish($proof, $staged);
        } catch (Throwable $e) {
            $this->discard($organizationId, $staged);
            throw $e;
        }
        if ($published['artifact_id'] !== $staged['artifact_id']) {
            $this->discard($organizationId, $staged);
        }

        return $published;
    }

    /**
     * @param  array{created: bool, artifact_id: string, sha256: string, size_bytes: int, object_key: string, artifact_key: string}  $staged
     * @return array{created: bool, artifact_id: string, sha256: string, size_bytes: int, object_key: string, artifact_key: string}
     */
    private function publish(LeaseProof $proof, array $staged): array
    {
        return $this->context->run($proof->identity->organizationId, function () use ($proof, $staged): array {
            $this->verify($proof);
            // Un envoi simultané de la même clé a pu aboutir pendant la réception : la tentative est verrouillée ici.
            $winner = $this->ready($proof->attemptId, $staged['artifact_key'], $staged['sha256']);
            if ($winner !== null) {
                return $winner;
            }
            // La purge a pu passer pendant la réception : ne jamais annoncer comme prêt un objet déjà effacé.
            if (DB::update("UPDATE artifacts SET state = 'ready', expires_at = NULL WHERE id = ? AND state = 'staged'", [$staged['artifact_id']]) !== 1) {
                throw LeaseGuard::lost();
            }

            return $staged;
        });
    }

    /**
     * L'objet non publié est supprimé tout de suite et sa place rendue ; en cas d'échec, la purge recommencera.
     *
     * @param  array{artifact_id: string, object_key: string}  $staged
     */
    private function discard(string $organizationId, array $staged): void
    {
        try {
            $this->context->run($organizationId, function () use ($staged): void {
                $row = DB::selectOne('SELECT id, size_bytes, state FROM artifacts WHERE id = ? FOR UPDATE', [$staged['artifact_id']]);
                // « ready » : la publication a abouti malgré l'erreur vue ici (connexion coupée au commit). « expired » : la purge est passée avant la fin de l'écriture.
                if ($row?->state !== 'ready') {
                    $this->storage->delete($staged['object_key']);
                    $this->expire($row === null || $row->state === 'expired' ? [] : [$row]);
                }
            });
        } catch (Throwable $e) {
            Log::warning('artifact_discard_failed', ['exception' => $e::class]);
        }
    }

    /** Supprime les objets non publiés ou conservés au-delà de leur durée. */
    public function purge(): int
    {
        return $this->tenants->each('purge_artifacts', function (): int {
            // Trois SBOM restent utiles, même échues, tant que l'application vit : la plus récente de chaque dépôt, la plus récente de
            // chaque image, et celles des versions en service (ADR-032 et 029). Sans elles, aucune vulnérabilité nouvelle n'est rapprochée.
            $rows = DB::select("SELECT a.id, a.object_key, a.size_bytes FROM artifacts a
                WHERE a.state IN ('staged', 'rejected', 'ready') AND a.expires_at <= clock_timestamp()
                  AND NOT (a.state = 'ready' AND a.kind = 'sbom' AND EXISTS (
                    SELECT FROM scans s JOIN applications p ON p.organization_id = s.organization_id AND p.id = s.application_id
                    WHERE s.organization_id = a.organization_id AND s.job_attempt_id = a.job_attempt_id AND s.status = 'ingested' AND p.archived_at IS NULL
                      AND NOT EXISTS (
                        SELECT FROM scans n JOIN artifacts x ON x.organization_id = n.organization_id AND x.job_attempt_id = n.job_attempt_id AND x.kind = 'sbom' AND x.state = 'ready'
                        WHERE n.organization_id = s.organization_id AND n.application_id = s.application_id AND n.resource_id = s.resource_id
                          AND n.requested_ref = s.requested_ref AND n.status = 'ingested' AND (n.started_at, n.id) > (s.started_at, s.id))))
                  AND NOT (a.state = 'ready' AND a.kind = 'sbom' AND EXISTS (
                    SELECT FROM evidence_imports i JOIN applications p ON p.organization_id = i.organization_id AND p.id = i.application_id
                    WHERE i.organization_id = a.organization_id AND i.id = a.import_id AND i.status IN ('received', 'accepted') AND p.archived_at IS NULL
                      AND NOT EXISTS (SELECT FROM evidence_imports n WHERE n.organization_id = i.organization_id AND n.resource_id = i.resource_id AND n.status IN ('received', 'accepted') AND (n.received_at, n.id) > (i.received_at, i.id))))
                  AND NOT (a.state = 'ready' AND a.kind = 'sbom' AND EXISTS (
                    SELECT FROM snapshots s JOIN (
                        SELECT DISTINCT ON (d.environment_id, r.component, d.evidence) d.organization_id, d.application_id, r.subject, r.reference FROM deployments d
                        JOIN deployment_resources r ON r.organization_id = d.organization_id AND r.deployment_id = d.id
                        ORDER BY d.environment_id, r.component, d.evidence, d.deployed_at DESC, d.recorded_at DESC, d.id DESC
                      ) v ON v.organization_id = s.organization_id AND v.reference = s.immutable_ref AND (v.subject = 'image') = (s.scope = 'artifact')
                      JOIN applications p ON p.organization_id = v.organization_id AND p.id = v.application_id AND p.archived_at IS NULL
                    WHERE s.organization_id = a.organization_id AND (s.import_id = a.import_id OR EXISTS (SELECT FROM sboms b WHERE b.organization_id = s.organization_id AND b.snapshot_id = s.id AND b.artifact_id = a.id))))
                ORDER BY a.expires_at LIMIT 200 FOR UPDATE OF a SKIP LOCKED");
            foreach ($rows as $row) {
                $this->storage->delete($row->object_key);
            }
            $this->expire($rows);

            return count($rows);
        });
    }

    /** Objets sans ligne en base : un arrêt brutal entre l'écriture et l'enregistrement, ou une base restaurée plus ancienne que le stockage. */
    public function sweepOrphans(): int
    {
        return $this->tenants->each('sweep_orphans', function (string $organizationId): int {
            $deleted = 0;
            foreach ($this->batches($this->storage->olderThan($organizationId, 2 * 3600 * (int) config('guardian.retention.staging_hours'))) as $keys) {
                $known = DB::table('artifacts')->whereIn('object_key', $keys)->where('state', '<>', 'expired')->pluck('object_key')->all();
                foreach (array_diff($keys, $known) as $key) {
                    $this->storage->delete($key);
                    $deleted++;
                }
            }

            return $deleted;
        });
    }

    /**
     * @param  iterable<string>  $keys
     * @return \Generator<int, list<string>>
     */
    private function batches(iterable $keys): \Generator
    {
        $batch = [];
        foreach ($keys as $key) {
            $batch[] = $key;
            if (count($batch) === 500) {
                yield $batch;
                $batch = [];
            }
        }
        if ($batch !== []) {
            yield $batch;
        }
    }

    /** @param array<object> $rows lignes verrouillées dont l'objet est supprimé */
    private function expire(array $rows): void
    {
        if ($rows !== []) {
            DB::table('artifacts')->whereIn('id', array_column($rows, 'id'))->update(['state' => 'expired']);
            $this->quota->release((int) array_sum(array_column($rows, 'size_bytes')));
        }
    }

    /** @return array{created: bool, artifact_id: string, sha256: string, size_bytes: int, object_key: string, artifact_key: string} */
    private function stage(LeaseProof $proof, string $key, string $sha256, int $size): array
    {
        $this->verify($proof);
        $existing = $this->ready($proof->attemptId, $key, $sha256);
        if ($existing !== null) {
            return $existing;
        }
        if (DB::table('artifacts')->where('job_attempt_id', $proof->attemptId)->count() >= self::MAX_PER_ATTEMPT) {
            throw Problem::conflict('ARTIFACT_LIMIT', 'Trop d\'artefacts pour cette tentative');
        }
        $this->quota->reserve($size);
        $id = (string) Str::uuid7();
        $object = "org/{$proof->identity->organizationId}/jobs/{$proof->jobId}/attempts/{$proof->attemptId}/".bin2hex(random_bytes(16));
        DB::insert(
            "INSERT INTO artifacts (id, organization_id, job_attempt_id, artifact_key, object_key, size_bytes, sha256, media_type, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, 'application/octet-stream', clock_timestamp() + make_interval(hours => ?))",
            [$id, $proof->identity->organizationId, $proof->attemptId, $key, $object, $size, $sha256, (int) config('guardian.retention.staging_hours')],
        );

        return ['created' => true, 'artifact_id' => $id, 'sha256' => $sha256, 'size_bytes' => $size, 'object_key' => $object, 'artifact_key' => $key];
    }

    /** @return array{created: bool, artifact_id: string, sha256: string, size_bytes: int, object_key: string, artifact_key: string}|null */
    private function ready(string $attemptId, string $key, string $sha256): ?array
    {
        $row = DB::selectOne("SELECT id, sha256, size_bytes, object_key FROM artifacts WHERE job_attempt_id = ? AND artifact_key = ? AND state = 'ready'", [$attemptId, $key]);
        if ($row === null) {
            return null;
        }
        if ($row->sha256 !== $sha256) {
            throw Problem::conflict('ARTIFACT_CONFLICT', 'Un autre contenu existe déjà sous cette clé');
        }

        return ['created' => false, 'artifact_id' => $row->id, 'sha256' => $sha256, 'size_bytes' => (int) $row->size_bytes, 'object_key' => $row->object_key, 'artifact_key' => $key];
    }

    private function verify(LeaseProof $proof): void
    {
        $attempt = $this->guard->lock($proof);
        $this->guard->assertLive($attempt);
        $this->guard->assertNotCancelled($attempt);
        $this->guard->assertRunning($attempt);
    }
}
