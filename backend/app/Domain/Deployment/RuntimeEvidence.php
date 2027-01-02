<?php

declare(strict_types=1);

namespace App\Domain\Deployment;

use Illuminate\Support\Facades\DB;

/** Synthèse par application des preuves de construction et de déploiement. Une seule requête pour toute une page. */
final class RuntimeEvidence
{
    /**
     * @param  list<string>  $applicationIds
     * @return array<string, array{build: string, runtime: string}>
     */
    public function of(array $applicationIds): array
    {
        $out = array_fill_keys($applicationIds, ['build' => 'not_observed', 'runtime' => 'not_observed']);
        foreach (DB::select(
            "WITH wanted AS (SELECT jsonb_array_elements_text(?::jsonb)::uuid AS id), latest AS (
                SELECT DISTINCT ON (d.environment_id, r.component, d.evidence) d.application_id, d.environment_id, r.component, d.evidence, r.subject, r.reference, d.deployed_at, d.recorded_at, d.id
                FROM deployments d JOIN deployment_resources r ON r.organization_id = d.organization_id AND r.deployment_id = d.id WHERE d.application_id IN (SELECT id FROM wanted)
                ORDER BY d.environment_id, r.component, d.evidence, d.deployed_at DESC, d.recorded_at DESC, d.id DESC
             ), services AS (
                SELECT COALESCE(a.application_id, d.application_id) AS application_id, a.id IS NULL AS declared_only,
                    a.id IS NOT NULL AND d.id IS NOT NULL AND (d.deployed_at, d.recorded_at, d.id) > (a.deployed_at, a.recorded_at, a.id) AND (d.subject, d.reference) IS DISTINCT FROM (a.subject, a.reference) AS divergent,
                    COALESCE(a.subject, d.subject) = 'removed' AS removed
                FROM (SELECT * FROM latest WHERE evidence = 'ci_attested') a FULL JOIN (SELECT * FROM latest WHERE evidence = 'declared') d ON d.environment_id = a.environment_id AND d.component = a.component
             )
             SELECT w.id, EXISTS (SELECT FROM evidence_imports i WHERE i.application_id = w.id AND i.status = 'accepted') AS imported,
                CASE WHEN bool_or(s.divergent) THEN 'divergent' WHEN bool_or(s.declared_only AND NOT s.removed) THEN 'declared' WHEN bool_or(NOT s.removed) THEN 'ci_attested' ELSE 'not_observed' END AS runtime
             FROM wanted w LEFT JOIN services s ON s.application_id = w.id GROUP BY w.id",
            [json_encode($applicationIds, JSON_THROW_ON_ERROR)],
        ) as $row) {
            $out[$row->id] = ['build' => $row->imported ? 'imported' : 'not_observed', 'runtime' => $row->runtime];
        }

        return $out;
    }
}
