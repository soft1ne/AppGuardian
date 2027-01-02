<?php

declare(strict_types=1);

namespace App\Domain\Remediation;

use Illuminate\Support\Facades\DB;

/** Où un paquet peut être corrigé : dépôts de l'application dont la dernière analyse de la branche suivie porte le constat. */
final class Sources
{
    public const array ECOSYSTEMS = ['npm', 'composer'];

    /** @return list<object> dépôts concernés par l'action, vide si elle n'est pas corrigeable ici */
    public static function of(object $action): array
    {
        $target = json_decode($action->target ?? 'null');
        if ($action->status !== 'open' || $action->eligibility !== 'eligible' || $action->kind !== 'upgrade_package' || ! in_array($target->ecosystem ?? null, self::ECOSYSTEMS, true) || ($target->to ?? null) === null) {
            return [];
        }

        return self::find($action->application_id, $target->ecosystem, $target->name);
    }

    /** @return list<object> */
    public static function find(string $applicationId, string $ecosystem, string $package, ?string $resourceId = null): array
    {
        return DB::select(
            "SELECT r.id AS resource_id, r.display_name AS name, r.default_ref, r.external_key, r.connection_id, c.pool_id, s.commit, s.scan_id, s.bundle_id, s.knowledge_at,
                jsonb_agg(DISTINCT k.version) AS versions, min(f.first_seen_at) AS first_seen_at,
                jsonb_agg(DISTINCT jsonb_build_object('advisory', f.rule_id, 'severity', f.severity, 'title', v.title, 'finding_id', f.id)) AS vulnerabilities
             FROM findings f JOIN components k ON k.organization_id = f.organization_id AND k.id = f.component_id
             JOIN resources r ON r.organization_id = f.organization_id AND r.id = f.resource_id JOIN connections c ON c.organization_id = r.organization_id AND c.id = r.connection_id
             LEFT JOIN vulnerabilities v ON v.organization_id = f.organization_id AND v.id = f.vulnerability_id
             JOIN LATERAL (SELECT n.immutable_ref AS commit, x.id AS scan_id, t.bundle_id, t.knowledge_at FROM scans x JOIN snapshots n ON n.organization_id = x.organization_id AND n.id = x.snapshot_id
                LEFT JOIN scan_runs t ON t.organization_id = x.organization_id AND t.scan_id = x.id AND t.scanner = 'trivy'
                WHERE x.organization_id = f.organization_id AND x.application_id = f.application_id AND x.resource_id = r.id AND x.requested_ref = r.default_ref AND x.status = 'ingested' ORDER BY x.started_at DESC, x.id DESC LIMIT 1) s ON true
             WHERE f.application_id = ? AND f.class = 'cve' AND f.status = 'open' AND f.source_ref = r.default_ref AND r.default_ref LIKE 'refs/heads/%' AND k.ecosystem = ? AND k.name = ? AND r.id = COALESCE(?::uuid, r.id)
             GROUP BY r.id, r.organization_id, c.pool_id, s.commit, s.scan_id, s.bundle_id, s.knowledge_at ORDER BY r.display_name, r.id",
            [$applicationId, $ecosystem, $package, $resourceId],
        );
    }
}
