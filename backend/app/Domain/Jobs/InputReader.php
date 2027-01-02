<?php

declare(strict_types=1);

namespace App\Domain\Jobs;

use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Storage\ArtifactStorage;
use App\Support\Problem;
use Illuminate\Support\Facades\DB;

/** Lecture, par l'agent qui tient le bail, du seul artefact que sa mission cite. */
final class InputReader
{
    /** Nature de l'artefact et préfixe des champs qui le citent, par type de mission. */
    private const array INPUTS = ['sbom.rescan' => ['sbom', 'sbom'], 'remediation.verify' => ['change_set', 'change_set'], 'change.publish' => ['change_set', 'change_set']];

    public function __construct(private readonly TenantContext $context, private readonly LeaseGuard $guard, private readonly ArtifactStorage $storage) {}

    /** @return array{stream: resource, sha256: string, size: int} */
    public function open(LeaseProof $proof, string $artifactId): array
    {
        $artifact = $this->context->run($proof->identity->organizationId, function () use ($proof, $artifactId): object {
            $attempt = $this->guard->lock($proof);
            $this->guard->assertLive($attempt);
            $this->guard->assertNotCancelled($attempt);
            $this->guard->assertRunning($attempt);

            [$kind, $prefix] = self::INPUTS[$attempt->job->type] ?? throw Problem::notFound();

            return DB::selectOne(
                "SELECT a.object_key, a.sha256, a.size_bytes FROM jobs j JOIN artifacts a ON a.organization_id = j.organization_id AND a.id = ? AND a.state = 'ready' AND a.kind = ?
                 WHERE j.id = ? AND j.parameters ->> ? = a.id::text AND j.parameters ->> ? = a.sha256", [$artifactId, $kind, $proof->jobId, "{$prefix}_artifact_id", "{$prefix}_sha256"]) ?? throw Problem::notFound();
        });
        $stream = $this->storage->read($artifact->object_key);
        $hash = hash_init('sha256');
        hash_update_stream($hash, $stream);
        if (! hash_equals($artifact->sha256, hash_final($hash)) || ! rewind($stream)) {
            throw new Problem(503, 'ARTIFACT_CORRUPTED', 'Preuve altérée ou illisible');
        }

        return ['stream' => $stream, 'sha256' => $artifact->sha256, 'size' => (int) $artifact->size_bytes];
    }
}
