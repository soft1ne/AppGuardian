<?php

declare(strict_types=1);

namespace App\Domain\Maintenance;

use App\Domain\Deployment\ExposureReconciler;
use App\Domain\Deployment\InService;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use Illuminate\Support\Facades\DB;

/**
 * Chaîne de recalcul d'une application : expositions, fins de support, plan, alertes. Chaque étape est idempotente et ne lit que la
 * base : un calcul perdu est refait, un calcul rejoué ne change rien.
 */
final class Refresh
{
    public function __construct(
        private readonly TenantContext $context,
        private readonly TenantDirectory $tenants,
        private readonly InService $inService,
        private readonly ExposureReconciler $exposures,
        private readonly SupportEvaluator $support,
        private readonly Planner $planner,
        private readonly Alerts $alerts,
    ) {}

    /** Une preuve nouvelle est arrivée. Écrit dans la transaction qui l'enregistre. */
    public function mark(string $applicationId): void
    {
        DB::insert(
            'INSERT INTO application_watch (organization_id, application_id, dirty_at) VALUES (?, ?, clock_timestamp()) ON CONFLICT (organization_id, application_id) DO UPDATE SET dirty_at = clock_timestamp()',
            [$this->context->id(), $applicationId],
        );
    }

    /** Applications en attente, et toutes les autres une fois par jour : le temps qui passe est lui aussi un changement. */
    public function due(int $limit = 20): int
    {
        return $this->tenants->each('refresh_maintenance', function (string $organizationId) use ($limit): int {
            $ids = $this->context->run($organizationId, fn (): array => array_column(DB::select(
                "SELECT a.id FROM applications a LEFT JOIN application_watch w ON w.organization_id = a.organization_id AND w.application_id = a.id
                 WHERE a.archived_at IS NULL AND (w.dirty_at IS NOT NULL OR w.planned_at IS NULL OR w.planned_at < clock_timestamp() - interval '24 hours') ORDER BY w.dirty_at NULLS LAST, w.planned_at NULLS FIRST LIMIT ?", [$limit]), 'id'));
            foreach ($ids as $id) {
                $this->context->run($organizationId, fn () => $this->run($id));
            }

            return count($ids);
        }, inTransaction: false);
    }

    /** À appeler dans le contexte du tenant. */
    public function run(string $applicationId): void
    {
        DB::insert('INSERT INTO application_watch (organization_id, application_id) VALUES (?, ?) ON CONFLICT DO NOTHING', [$this->context->id(), $applicationId]);
        // Le verrou de ligne sérialise les calculs ; une preuve arrivée pendant le calcul redemandera son passage.
        DB::selectOne('SELECT 1 FROM application_watch WHERE application_id = ? FOR UPDATE', [$applicationId]);
        $places = $this->inService->of($applicationId);
        $this->exposures->reconcile($applicationId, $places);
        $this->support->evaluate($applicationId, $places);
        $this->planner->rebuild($applicationId, $places);
        $this->alerts->sync($applicationId);
        DB::update('UPDATE application_watch SET dirty_at = NULL, planned_at = clock_timestamp() WHERE application_id = ?', [$applicationId]);
    }
}
