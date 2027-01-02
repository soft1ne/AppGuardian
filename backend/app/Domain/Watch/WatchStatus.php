<?php

declare(strict_types=1);

namespace App\Domain\Watch;

use App\Domain\Evaluation\EvaluationLauncher;
use App\Domain\Inventory\Coverage;
use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;

/** Ce qui permet, ou empêche, la veille : catalogue, agents, bases, e-mail. */
final class WatchStatus
{
    /** @return array{catalogue: ?object, pools: list<array<string, mixed>>} */
    public function read(): array
    {
        $stale = Coverage::staleBefore(CarbonImmutable::now());
        $pools = [];
        foreach (DB::select(
            "SELECT p.id, p.name, p.enabled AND p.allowed_job_types @> '[\"sbom.rescan\"]' AS allowed, count(g.id) AS online, count(g.id) FILTER (WHERE jsonb_exists(g.capabilities, ?)) AS able,
                (array_agg(g.knowledge_bundle_id ORDER BY g.knowledge_at DESC NULLS LAST))[1] AS bundle, max(g.knowledge_at) AS knowledge_at
             FROM agent_pools p LEFT JOIN agents g ON g.organization_id = p.organization_id AND g.pool_id = p.id AND g.status = 'active' AND g.last_seen_at > clock_timestamp() - make_interval(secs => ?)
             GROUP BY p.organization_id, p.id ORDER BY p.name, p.id LIMIT 200", [EvaluationLauncher::CAPABILITY, (int) config('guardian.agents.offline_after')]) as $p) {
            $pools[] = [
                'pool_id' => $p->id, 'pool_name' => $p->name, 'agents_online' => (int) $p->online,
                'recalculation' => match (true) {
                    ! $p->allowed => 'not_allowed',
                    (int) $p->online === 0 => 'no_agent',
                    (int) $p->able === 0 => 'unsupported',
                    default => 'ready',
                },
                'knowledge_bundle_id' => $p->knowledge_at === null ? null : $p->bundle, 'knowledge_updated_at' => $p->knowledge_at,
                'stale' => $p->knowledge_at === null || CarbonImmutable::parse($p->knowledge_at)->lessThan($stale),
            ];
        }

        return ['catalogue' => DB::selectOne('SELECT bundle_id, sequence, issued_at, expires_at, catalogue_updated_at, expires_at <= clock_timestamp() AS stale FROM bundles WHERE active'), 'pools' => $pools];
    }
}
