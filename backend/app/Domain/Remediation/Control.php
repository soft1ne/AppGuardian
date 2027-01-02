<?php

declare(strict_types=1);

namespace App\Domain\Remediation;

use App\Domain\Audit\Audit;
use App\Domain\Jobs\JobCancellation;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use App\Support\Problem;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

/**
 * Arrêt d'urgence, par organisation ou pour toute l'installation (ADR-037). Un verrou partagé accompagne chaque création de mission :
 * une correction est donc soit refusée, soit déjà visible de l'arrêt, qui l'annule.
 */
final class Control
{
    public function __construct(private readonly TenantContext $context, private readonly TenantDirectory $tenants, private readonly JobCancellation $jobs, private readonly Audit $audit) {}

    /** @return array{stopped: bool, scope: ?string, reason: ?string, changed_by: ?string, changed_at: ?string} */
    public function state(): array
    {
        $all = DB::selectOne('SELECT remediation_stopped_at AS at, remediation_stop_reason AS reason FROM installation_state');
        if ($all === null || $all->at !== null) { // ligne absente : arrêté, par prudence
            return ['stopped' => true, 'scope' => 'installation', 'reason' => $all?->reason, 'changed_by' => null, 'changed_at' => $all?->at];
        }
        $own = DB::selectOne('SELECT c.stopped, c.reason, c.changed_at, u.email FROM remediation_control c LEFT JOIN users u ON u.id = c.user_id');

        return ['stopped' => $own !== null && $own->stopped, 'scope' => $own !== null && $own->stopped ? 'organization' : null, 'reason' => $own?->reason, 'changed_by' => $own?->email, 'changed_at' => $own?->changed_at];
    }

    /** À appeler avant toute création de mission de correction, dans la même transaction. */
    public function running(): bool
    {
        DB::select("SELECT pg_advisory_xact_lock_shared(hashtextextended('remediation-control:' || ?, 0))", [$this->context->id()]);

        return ! $this->state()['stopped'];
    }

    public function assertRunning(): void
    {
        if (! $this->running()) {
            throw Problem::conflict('REMEDIATION_STOPPED', 'Les corrections sont arrêtées', 'Un arrêt d\'urgence est en cours. L\'analyse continue.');
        }
    }

    public function set(bool $stopped, string $reason): void
    {
        $this->lock();
        DB::insert('INSERT INTO remediation_control (organization_id, stopped, reason, user_id) VALUES (?, ?, ?, ?)
            ON CONFLICT (organization_id) DO UPDATE SET stopped = EXCLUDED.stopped, reason = EXCLUDED.reason, user_id = EXCLUDED.user_id, changed_at = clock_timestamp()',
            [$this->context->id(), $stopped ? 'true' : 'false', $reason, Auth::id()]);
        $cancelled = $stopped ? $this->cancelAll() : 0;
        $this->audit->user($stopped ? 'remediations.stopped' : 'remediations.resumed', 'organization', $this->context->id(), ['reason' => $reason, 'cancelled' => $cancelled]);
    }

    /** Commande d'exploitation. Le drapeau est validé avant le passage dans chaque organisation : rien ne se crée entre les deux. */
    public function setInstallation(?string $reason): int
    {
        DB::update('UPDATE installation_state SET remediation_stopped_at = '.($reason === null ? 'NULL' : 'clock_timestamp()').', remediation_stop_reason = ?', [$reason]);

        return $this->tenants->each('remediation_control', function (string $organizationId) use ($reason): int {
            $this->lock();
            $cancelled = $reason === null ? 0 : $this->cancelAll();
            $this->audit->system($reason === null ? 'remediations.resumed' : 'remediations.stopped', 'organization', $organizationId, ['scope' => 'installation', 'reason' => $reason, 'cancelled' => $cancelled]);

            return $cancelled;
        });
    }

    private function lock(): void
    {
        DB::select("SELECT pg_advisory_xact_lock(hashtextextended('remediation-control:' || ?, 0))", [$this->context->id()]);
    }

    private function cancelAll(): int
    {
        // Les publications en cours gardent leur état jusqu'à la relecture de l'hôte Git : on ne suppose pas que rien n'a été écrit.
        DB::update("UPDATE remediations SET status = 'cancelled', reason = 'stopped', reason_subject = NULL, updated_at = clock_timestamp() WHERE status IN ('preparing', 'verifying')");
        $ids = DB::table('jobs')->whereIn('type', ['remediation.resolve', 'remediation.verify', 'change.publish'])->whereIn('status', ['pending', 'leased', 'running', 'retry_wait'])
            ->whereNull('cancellation_requested_at')->orderBy('id')->pluck('id')->all();
        foreach ($ids as $id) {
            $this->jobs->request($id, 'arrêt d\'urgence');
        }

        return count($ids);
    }
}
