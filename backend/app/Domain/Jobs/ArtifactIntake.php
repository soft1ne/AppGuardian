<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use App\Infrastructure\Storage\ArtifactStorage;
use App\Support\Problem;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Réception d'artefacts : bail vérifié avant réception, puis de nouveau avant publication. */
final class ArtifactIntake
{
    private const int MAX_PER_ATTEMPT = 64;

    public function __construct(
        private readonly TenantContext $context,
        private readonly TenantDirectory $tenants,
        private readonly LeaseGuard $guard,
        private readonly ArtifactStorage $storage,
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
        $written = $this->storage->write($staged['object_key'], $stream, $size);
        if ($written['size'] !== $size || ! hash_equals($sha256, $written['sha256'])) {
            // La ligne reste « staged » : la purge supprimera l'objet.
            throw Problem::invalid(['X-Content-SHA256' => ['contenu non conforme à la taille ou à l\'empreinte annoncée']], 'DIGEST_MISMATCH');
        }

        return $this->context->run($organizationId, function () use ($proof, $staged): array {
            $this->verify($proof);
            // Un envoi simultané de la même clé a pu aboutir pendant la réception : la tentative est verrouillée ici.
            $winner = $this->ready($proof->attemptId, $staged['artifact_key'], $staged['sha256']);
            if ($winner !== null) {
                return $winner;
            }
            DB::update("UPDATE artifacts SET state = 'ready', expires_at = NULL WHERE id = ? AND state = 'staged'", [$staged['artifact_id']]);

            return $staged;
        });
    }

    /** Supprime les objets non publiés arrivés à échéance. */
    public function purge(): int
    {
        return $this->tenants->each('purge_artifacts', function (): int {
            $rows = DB::select("SELECT id, object_key FROM artifacts WHERE state IN ('staged', 'rejected') AND expires_at <= clock_timestamp() ORDER BY expires_at LIMIT 200 FOR UPDATE SKIP LOCKED");
            foreach ($rows as $row) {
                $this->storage->delete($row->object_key);
                DB::update("UPDATE artifacts SET state = 'expired' WHERE id = ?", [$row->id]);
            }

            return count($rows);
        });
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
