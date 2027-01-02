<?php

declare(strict_types=1);

namespace App\Domain\Tenancy;

use Closure;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Throwable;

/** Énumère les tenants pour les tâches globales, puis traite chacun dans son propre contexte. */
final class TenantDirectory
{
    public function __construct(private readonly TenantContext $context) {}

    /**
     * L'échec d'un tenant n'empêche pas le traitement des autres.
     *
     * @param  Closure(string): int  $callback
     */
    public function each(string $task, Closure $callback, bool $inTransaction = true): int
    {
        $total = 0;
        foreach (DB::table('tenant_registry')->orderBy('organization_id')->pluck('organization_id') as $id) {
            try {
                $total += $inTransaction ? $this->context->run($id, fn () => $callback($id)) : $callback($id);
            } catch (Throwable $e) {
                Log::error('tenant_task_failed', ['task' => $task, 'organization_id' => $id, 'exception' => $e::class]);
            }
        }

        return $total;
    }
}
