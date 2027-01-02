<?php

declare(strict_types=1);

namespace App\Domain\Remediation;

use App\Domain\Agents\AgentPool;
use App\Domain\Audit\Audit;
use App\Domain\Inventory\ConnectionRegistry;
use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

/** Autorisation de publier, dépôt par dépôt (ADR-036). Désactivée par défaut ; le publicateur garde le dernier mot avec sa configuration locale. */
final class Publication
{
    public function __construct(private readonly TenantContext $context, private readonly Control $control, private readonly Audit $audit) {}

    public function setting(string $resourceId): object
    {
        $row = DB::selectOne("SELECT r.id AS resource_id, r.display_name, r.connection_id, COALESCE(s.mode, 'download') AS mode, COALESCE(s.opening_effect, 'unknown') AS opening_effect, s.pool_id, s.unprotected_accepted_at, u.email AS unprotected_accepted_by
            FROM resources r LEFT JOIN publication_settings s ON s.organization_id = r.organization_id AND s.resource_id = r.id LEFT JOIN users u ON u.id = s.unprotected_accepted_by
            WHERE r.id = ? AND r.type = 'repository'", [$resourceId]) ?? throw Problem::notFound();
        $row->publishers_ready = $row->pool_id === null ? 0 : $this->ready($row->pool_id, $row->connection_id);

        return $row;
    }

    public function configure(string $resourceId, object $body): void
    {
        $this->setting($resourceId);
        $pool = $body->pool_id ?? null;
        if ($pool !== null && ! in_array('change.publish', AgentPool::query()->find($pool)?->getAttribute('allowed_job_types') ?? [], true)) {
            throw Problem::invalid(['pool_id' => ['un pool réservé à la publication est attendu']]);
        }
        if ($body->mode === 'draft' && $pool === null) {
            throw Problem::invalid(['pool_id' => ['indiquez le pool de publication']]);
        }
        if ($body->mode === 'draft' && $body->opening_effect !== 'none') {
            throw Problem::invalid(['opening_effect' => ['publication possible seulement si l\'ouverture d\'une demande ne déploie rien']]);
        }
        // Un accord déjà donné garde sa date et son auteur ; retiré puis redonné, il est daté de nouveau.
        DB::insert(
            'INSERT INTO publication_settings AS p (organization_id, resource_id, mode, opening_effect, pool_id, unprotected_accepted_at, unprotected_accepted_by)
             SELECT ?, ?, ?, ?, ?::uuid, CASE WHEN a.yes THEN clock_timestamp() END, CASE WHEN a.yes THEN ?::uuid END FROM (SELECT ?::boolean AS yes) a
             ON CONFLICT (organization_id, resource_id) DO UPDATE SET mode = EXCLUDED.mode, opening_effect = EXCLUDED.opening_effect, pool_id = EXCLUDED.pool_id, updated_at = clock_timestamp(),
               unprotected_accepted_at = CASE WHEN EXCLUDED.unprotected_accepted_at IS NOT NULL THEN COALESCE(p.unprotected_accepted_at, EXCLUDED.unprotected_accepted_at) END,
               unprotected_accepted_by = CASE WHEN EXCLUDED.unprotected_accepted_by IS NOT NULL THEN COALESCE(p.unprotected_accepted_by, EXCLUDED.unprotected_accepted_by) END',
            [$this->context->id(), $resourceId, $body->mode, $body->opening_effect, $pool, Auth::id(), $body->accept_unprotected_target ? 'true' : 'false'],
        );
        $this->audit->user('publication_settings.updated', 'resource', $resourceId, ['mode' => $body->mode, 'opening_effect' => $body->opening_effect, 'pool_id' => $pool, 'accept_unprotected_target' => $body->accept_unprotected_target]);
    }

    /**
     * Ce qui empêche de publier. Liste vide : possible.
     *
     * @param  ?object  $repository  faits relevés par la vérification
     * @return list<string>
     */
    public function obstacles(object $setting, ?object $repository): array
    {
        $effects = $repository->branch_effects ?? [];
        $protected = $repository->target_protected ?? null;
        $accepted = $setting->unprotected_accepted_at !== null;
        $pool = $setting->pool_id === null ? null : AgentPool::query()->find($setting->pool_id);
        $observer = DB::selectOne("SELECT p.allowed_job_types @> jsonb_build_array('change.observe') AS ok FROM connections c JOIN agent_pools p ON p.organization_id = c.organization_id AND p.id = c.pool_id WHERE c.id = ?", [$setting->connection_id]);

        return array_keys(array_filter([
            'stopped' => $this->control->state()['stopped'],
            'publication_disabled' => $setting->mode !== 'draft',
            'opening_effect_unknown' => $setting->opening_effect === 'unknown',
            'opening_deploys' => $setting->opening_effect === 'deploys',
            'publisher_missing' => $setting->mode === 'draft' && ($pool === null || ! $pool->getAttribute('enabled') || ! in_array('change.publish', $pool->getAttribute('allowed_job_types'), true)),
            'publisher_offline' => $setting->mode === 'draft' && $setting->publishers_ready === 0,
            'observer_missing' => ! ($observer->ok ?? false),
            'workflow_acts_on_opening' => in_array('github_pull_request_target', $effects, true),
            'workflow_unreadable' => in_array('github_workflow_unreadable', $effects, true),
            'target_unprotected' => $protected === false && ! $accepted,
            'target_protection_unknown' => $protected === null && ! $accepted,
            'workflow_with_secrets' => $protected !== true && $accepted && array_intersect($effects, ['github_push_with_secrets', 'github_pull_request_with_secrets']) !== [],
        ]));
    }

    /** Publicateurs en ligne qui annoncent cette connexion. */
    private function ready(string $poolId, string $connectionId): int
    {
        return (int) DB::selectOne("SELECT count(*) AS n FROM agents WHERE pool_id = ? AND status = 'active' AND capabilities @> jsonb_build_array('git.publish.v1', ?::text)
            AND last_seen_at > clock_timestamp() - make_interval(secs => ?)", [$poolId, ConnectionRegistry::capability($connectionId), (int) config('guardian.agents.offline_after')])->n;
    }
}
