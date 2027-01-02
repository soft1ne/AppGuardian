<?php

declare(strict_types=1);

namespace App\Domain\Remediation;

use App\Domain\Audit\Audit;
use App\Domain\Deployment\InService;
use App\Domain\Maintenance\Versions;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use App\Support\Problem;
use Illuminate\Support\Facades\DB;

/** Suivi sans clic : relit l'hôte Git, repère les bases dépassées, et ne dit « déployée » que sur une preuve de production. */
final class Followup
{
    public function __construct(private readonly TenantContext $context, private readonly TenantDirectory $tenants, private readonly Workflow $workflow, private readonly InService $inService, private readonly Audit $audit) {}

    public function run(): int
    {
        return $this->tenants->each('remediation_followup', function (string $organizationId): int {
            $done = $this->context->run($organizationId, fn (): int => $this->outdated() + $this->observe());

            return $done + $this->context->run($organizationId, fn (): int => $this->deployed());
        }, inTransaction: false);
    }

    /** Une analyse plus récente a vu un autre commit : ce qui a été vérifié ne correspond plus à la branche. */
    private function outdated(): int
    {
        $rows = DB::select("UPDATE remediations r SET status = 'stale', reason = 'base_changed', reason_subject = NULL, updated_at = clock_timestamp()
            FROM remediation_revisions v, resources x WHERE r.status IN ('verified', 'approved') AND v.organization_id = r.organization_id AND v.remediation_id = r.id AND v.number = r.revision AND x.organization_id = r.organization_id AND x.id = r.resource_id
              AND (SELECT n.immutable_ref FROM scans s JOIN snapshots n ON n.organization_id = s.organization_id AND n.id = s.snapshot_id WHERE s.organization_id = r.organization_id AND s.application_id = r.application_id AND s.resource_id = r.resource_id
                AND s.requested_ref = x.default_ref AND s.status = 'ingested' AND s.started_at > v.created_at ORDER BY s.started_at DESC, s.id DESC LIMIT 1) <> v.base_commit RETURNING r.id");
        foreach ($rows as $row) {
            $this->audit->system('remediations.stale', 'remediation', $row->id, ['reason' => 'base_changed']);
        }

        return count($rows);
    }

    private function observe(): int
    {
        $rows = DB::select("SELECT r.* FROM remediations r WHERE r.status IN ('publishing', 'published') AND r.next_observe_at <= clock_timestamp()
            AND NOT EXISTS (SELECT FROM jobs j WHERE j.organization_id = r.organization_id AND j.id = r.observe_job_id AND j.status NOT IN ('succeeded', 'failed', 'cancelled')) ORDER BY r.next_observe_at LIMIT 50 FOR UPDATE OF r SKIP LOCKED");
        foreach ($rows as $r) {
            $v = $this->workflow->revision($r);
            try {
                $job = $this->workflow->observe($r, $v, DB::table('connections')->where('id', $v->connection_id)->value('pool_id'));
            } catch (Problem) { // pool modifié depuis : l'incertitude reste visible jusqu'à ce que l'observation soit de nouveau permise
                $job = null;
            }
            DB::update('UPDATE remediations SET observe_job_id = ?, next_observe_at = clock_timestamp() + make_interval(mins => ?) WHERE id = ?', [$job, (int) config('guardian.remediation.observe_minutes'), $r->id]);
        }

        return count($rows);
    }

    private function deployed(): int
    {
        $count = 0;
        foreach (DB::select("SELECT r.* FROM remediations r JOIN applications a ON a.organization_id = r.organization_id AND a.id = r.application_id AND a.archived_at IS NULL WHERE r.status = 'merged' ORDER BY r.updated_at LIMIT 100 FOR UPDATE OF r SKIP LOCKED") as $r) {
            if ($this->state($r) === 'observed') {
                DB::update("UPDATE remediations SET status = 'deployed', updated_at = clock_timestamp() WHERE id = ?", [$r->id]);
                $this->audit->system('remediations.deployed', 'remediation', $r->id);
                $count++;
            }
        }

        return $count;
    }

    /**
     * « observed » : une version mise en production après la fusion contient la version corrigée, et aucune version en production n'en contient une ancienne.
     * Un contenu de production inconnu ne permet pas de conclure.
     *
     * @return 'not_merged'|'waiting'|'observed'|'unknown'
     */
    public function state(object $r): string
    {
        if (! in_array($r->status, ['merged', 'deployed'], true)) {
            return 'not_merged';
        }
        if ($r->status === 'deployed') {
            return 'observed';
        }
        $services = [];
        foreach ($this->inService->of($r->application_id) as $place) {
            if ($place['kind'] === 'prod') {
                $services = [...$services, ...$place['services']];
            }
        }
        if ($services === [] || $r->merged_at === null || array_any($services, fn (array $s) => $s['snapshot_id'] === null || $s['evaluation']['id'] === null)) {
            return 'unknown';
        }
        $proven = false;
        foreach ($services as $s) {
            $versions = array_column(DB::select('SELECT c.version FROM snapshot_components x JOIN components c ON c.organization_id = x.organization_id AND c.id = x.component_id WHERE x.snapshot_id = ? AND c.ecosystem = ? AND c.name = ?', [$s['snapshot_id'], $r->ecosystem, $r->package]), 'version');
            if (array_any($versions, fn (string $v) => ! Versions::comparable($v) || Versions::compare($v, $r->to_version) < 0)) {
                return 'waiting';
            }
            $proven = $proven || ($versions !== [] && new \DateTimeImmutable($s['deployed_at']) >= new \DateTimeImmutable($r->merged_at));
        }

        return $proven ? 'observed' : 'waiting';
    }
}
