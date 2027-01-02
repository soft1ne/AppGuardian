<?php

declare(strict_types=1);

namespace App\Domain\Watch;

use App\Domain\Evaluation\EvaluationLauncher;
use App\Domain\Inventory\ScanLauncher;
use App\Domain\Tenancy\TenantDirectory;
use App\Support\Problem;
use Illuminate\Support\Facades\DB;

/**
 * Veille sans commit ni clic (ADR-033). Ne fait que créer des missions ordinaires, sous les mêmes quotas et baux que les autres.
 * Deux planificateurs simultanés ne créent rien en double : analyse verrouillée par organisation, recalcul par clé d'idempotence.
 */
final class Watcher
{
    /** Par organisation et par passage : une grande organisation ne remplit pas la file d'un coup. */
    private const int BATCH = 10;

    public function __construct(private readonly TenantDirectory $tenants, private readonly ScanLauncher $scans, private readonly EvaluationLauncher $evaluations) {}

    public function run(): int
    {
        return $this->tenants->each('watch', fn (string $id): int => $this->scan($id) + $this->recalculate());
    }

    private function scan(string $organizationId): int
    {
        DB::select("SELECT pg_advisory_xact_lock(hashtextextended('watch:' || ?, 0))", [$organizationId]);
        $rows = DB::select(
            "SELECT a.application_id, a.resource_id, r.default_ref FROM application_resources a
             JOIN applications p ON p.organization_id = a.organization_id AND p.id = a.application_id AND p.archived_at IS NULL
             JOIN resources r ON r.organization_id = a.organization_id AND r.id = a.resource_id
             JOIN connections c ON c.organization_id = r.organization_id AND c.id = r.connection_id
             JOIN agent_pools o ON o.organization_id = c.organization_id AND o.id = c.pool_id AND o.enabled AND o.allowed_job_types @> '[\"repository.scan\"]'
             LEFT JOIN LATERAL (SELECT status, created_at FROM scans s WHERE s.organization_id = a.organization_id AND s.application_id = a.application_id AND s.resource_id = a.resource_id AND s.requested_ref = r.default_ref
                ORDER BY created_at DESC, id DESC LIMIT 1) l ON true
             WHERE (l.created_at IS NULL OR (l.status <> 'pending' AND l.created_at < clock_timestamp() - make_interval(hours => ?)))
               AND EXISTS (SELECT FROM agents g WHERE g.organization_id = c.organization_id AND g.pool_id = c.pool_id AND g.status = 'active' AND g.last_seen_at > clock_timestamp() - make_interval(secs => ?) AND jsonb_exists(g.capabilities, 'connection.' || c.id))
             ORDER BY l.created_at NULLS FIRST, a.resource_id LIMIT ?",
            [(int) config('guardian.watch.scan_interval_hours'), (int) config('guardian.agents.offline_after'), self::BATCH],
        );
        $launched = 0;
        foreach ($rows as $row) {
            try {
                $this->scans->launch($row->application_id, $row->resource_id, $row->default_ref, 'source-standard-v1');
                $launched++;
            } catch (Problem $e) {
                if ($e->status !== 429) {
                    throw $e;
                }
                break; // quota d'analyses atteint : reprise au prochain passage
            }
        }

        return $launched;
    }

    /** Une SBOM suivie est recalculée dès qu'un agent de sa zone annonce une base plus récente que celle de sa dernière évaluation. */
    private function recalculate(): int
    {
        $rows = DB::select(
            "WITH followed AS (
                SELECT snapshot_id AS id FROM (SELECT DISTINCT ON (s.application_id, s.resource_id) s.snapshot_id FROM scans s JOIN resources r ON r.organization_id = s.organization_id AND r.id = s.resource_id AND r.default_ref = s.requested_ref
                    JOIN applications p ON p.organization_id = s.organization_id AND p.id = s.application_id AND p.archived_at IS NULL WHERE s.status = 'ingested' ORDER BY s.application_id, s.resource_id, s.started_at DESC, s.id DESC) x
                UNION SELECT snapshot_id FROM (SELECT DISTINCT ON (i.resource_id) i.snapshot_id FROM evidence_imports i JOIN applications p ON p.organization_id = i.organization_id AND p.id = i.application_id AND p.archived_at IS NULL
                    WHERE i.status IN ('received', 'accepted') ORDER BY i.resource_id, i.received_at DESC, i.id DESC) y
                UNION SELECT n.id FROM (SELECT DISTINCT ON (d.environment_id, r.component, d.evidence) d.organization_id, d.application_id, r.subject, r.reference FROM deployments d
                    JOIN deployment_resources r ON r.organization_id = d.organization_id AND r.deployment_id = d.id JOIN applications p ON p.organization_id = d.organization_id AND p.id = d.application_id AND p.archived_at IS NULL
                    ORDER BY d.environment_id, r.component, d.evidence, d.deployed_at DESC, d.recorded_at DESC, d.id DESC) v
                    JOIN snapshots n ON n.organization_id = v.organization_id AND n.immutable_ref = v.reference AND (n.scope = 'artifact') = (v.subject = 'image')
             )
             SELECT s.id, k.at, to_char(k.at AT TIME ZONE 'UTC', 'YYYYMMDDHH24MISS') AS version, to_char(clock_timestamp() AT TIME ZONE 'UTC', 'YYYYMMDD') AS day
             FROM followed f JOIN snapshots s ON s.id = f.id JOIN resources r ON r.organization_id = s.organization_id AND r.id = s.resource_id
             LEFT JOIN evidence_imports i ON i.organization_id = s.organization_id AND i.id = s.import_id
             LEFT JOIN connections c ON c.organization_id = r.organization_id AND c.id = r.connection_id
             JOIN LATERAL (SELECT max(g.knowledge_at) AS at FROM agents g WHERE g.organization_id = s.organization_id AND g.pool_id = COALESCE(r.pool_id, c.pool_id) AND g.status = 'active'
                AND g.last_seen_at > clock_timestamp() - make_interval(secs => ?) AND jsonb_exists(g.capabilities, ?)) k ON k.at IS NOT NULL
             LEFT JOIN LATERAL (SELECT max(e.knowledge_at) FILTER (WHERE e.status = 'ingested' AND e.completeness <> 'error') AS at, COALESCE(bool_or(e.status = 'pending'), false) AS pending,
                max(e.created_at) AS tried FROM evaluations e WHERE e.organization_id = s.organization_id AND e.snapshot_id = s.id) e ON true
             -- Un même essai, base et jour, n'est tenté qu'une fois : une panne durable ne crée pas une mission par minute.
             WHERE NOT e.pending AND (e.at IS NULL OR e.at < k.at) AND (i.id IS NULL OR i.status <> 'rejected')
             ORDER BY e.tried NULLS FIRST, s.id LIMIT 200",
            [(int) config('guardian.agents.offline_after'), EvaluationLauncher::CAPABILITY],
        );
        $launched = 0;
        foreach ($rows as $row) {
            if ($launched >= self::BATCH) {
                break;
            }
            if ($this->evaluations->launch($row->id, "{$row->version}:{$row->day}") !== null) {
                $launched++;
            }
        }

        return $launched;
    }
}
