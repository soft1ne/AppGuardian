<?php

declare(strict_types=1);

namespace App\Domain\Evaluation;

use App\Domain\Jobs\JobFactory;
use App\Domain\Jobs\JobTypeRegistry;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Confie une SBOM conservée à un agent de la zone d'où elle vient. */
final class EvaluationLauncher
{
    public const string CAPABILITY = 'trivy.sbom.v1';

    public function __construct(private readonly TenantContext $context, private readonly JobFactory $jobs, private readonly JobTypeRegistry $types) {}

    /** @return ?string évaluation créée ou en cours ; null si rien ne peut être lancé */
    public function launch(string $snapshotId, string $reason): ?string
    {
        // Un même instantané n'a qu'un recalcul à la fois, même demandé par deux planificateurs.
        DB::select("SELECT pg_advisory_xact_lock(hashtextextended('evaluate:' || ?, 0))", [$snapshotId]);
        $pending = DB::selectOne("SELECT id FROM evaluations WHERE snapshot_id = ? AND status = 'pending'", [$snapshotId]);
        if ($pending !== null) {
            return $pending->id;
        }
        $source = DB::selectOne(
            "SELECT a.id AS artifact_id, a.sha256, a.size_bytes, r.id AS resource_id, COALESCE(r.pool_id, c.pool_id) AS pool_id, p.allowed_job_types, p.enabled,
                COALESCE(r.application_id, (SELECT application_id FROM scans WHERE organization_id = s.organization_id AND snapshot_id = s.id ORDER BY started_at DESC LIMIT 1)) AS application_id
             FROM snapshots s JOIN resources r ON r.organization_id = s.organization_id AND r.id = s.resource_id
             LEFT JOIN connections c ON c.organization_id = r.organization_id AND c.id = r.connection_id
             JOIN agent_pools p ON p.organization_id = r.organization_id AND p.id = COALESCE(r.pool_id, c.pool_id)
             JOIN LATERAL (SELECT x.id, x.sha256, x.size_bytes FROM artifacts x WHERE x.organization_id = s.organization_id AND x.state = 'ready' AND x.kind = 'sbom'
                AND (x.import_id = s.import_id OR x.id IN (SELECT artifact_id FROM sboms WHERE organization_id = s.organization_id AND snapshot_id = s.id)) ORDER BY x.created_at DESC LIMIT 1) a ON true
             WHERE s.id = ?", [$snapshotId],
        );
        $definition = $this->types->get('sbom.rescan');
        if ($source === null || $definition === null || ! $source->enabled || ! in_array('sbom.rescan', json_decode($source->allowed_job_types), true)) {
            return null;
        }
        $jobId = $this->jobs->create($source->pool_id, 'sbom.rescan', (object) [
            'snapshot_id' => $snapshotId, 'sbom_artifact_id' => $source->artifact_id, 'sbom_sha256' => $source->sha256, 'sbom_size_bytes' => (int) $source->size_bytes,
            'profile' => 'sbom-rescan-v1', 'knowledge_bundle_id' => 'installed',
        ], "rescan:{$snapshotId}:{$reason}", applicationId: $source->application_id, resourceId: $source->resource_id);
        $inserted = DB::select(
            "INSERT INTO evaluations (id, organization_id, snapshot_id, job_id, origin) VALUES (?, ?, ?, ?, 'recalculation') ON CONFLICT (organization_id, job_id) DO NOTHING RETURNING id",
            [(string) Str::uuid7(), $this->context->id(), $snapshotId, $jobId],
        );

        return $inserted[0]->id ?? null;
    }
}
