<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use App\Domain\Audit\Audit;
use App\Domain\Jobs\JobFactory;
use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

final class ScanLauncher
{
    public function __construct(private readonly TenantContext $context, private readonly JobFactory $jobs, private readonly Audit $audit) {}

    public function launch(string $applicationId, string $resourceId, ?string $ref, string $profile): string
    {
        $target = DB::selectOne(
            'SELECT r.default_ref, r.external_key, c.id AS connection_id, c.pool_id FROM application_resources a
             JOIN resources r ON r.organization_id = a.organization_id AND r.id = a.resource_id JOIN connections c ON c.organization_id = r.organization_id AND c.id = r.connection_id
             WHERE a.application_id = ? AND a.resource_id = ?', [$applicationId, $resourceId],
        ) ?? throw Problem::invalid(['resource_id' => ['dépôt non rattaché à cette application']]);
        // Compte exact même avec des demandes simultanées.
        DB::select("SELECT pg_advisory_xact_lock(hashtextextended('launch:' || ?, 0))", [$this->context->id()]);
        if (DB::table('scans')->where('status', 'pending')->count() >= (int) config('guardian.inventory.max_active_scans')) {
            throw new Problem(429, 'TOO_MANY_SCANS', 'Trop d\'analyses en cours dans cette organisation');
        }
        $ref ??= $target->default_ref;
        $jobId = $this->jobs->create($target->pool_id, 'repository.scan', (object) [
            'resource_id' => $resourceId, 'connection_id' => $target->connection_id, 'locator' => (object) ['project_key' => $target->external_key, 'ref' => $ref],
            // « installed » : la base présente dans la zone ; son identifiant et sa date réels reviennent avec le résultat.
            'profile' => $profile, 'knowledge_bundle_id' => 'installed',
        ], applicationId: $applicationId, resourceId: $resourceId, capability: ConnectionRegistry::capability($target->connection_id));
        $scan = Scan::create(['application_id' => $applicationId, 'resource_id' => $resourceId, 'job_id' => $jobId, 'requested_ref' => $ref, 'profile' => $profile, 'created_by' => Auth::id()]);
        $this->audit->user('scans.requested', 'scan', $scan->id, ['application_id' => $applicationId, 'resource_id' => $resourceId, 'job_id' => $jobId]);

        return $scan->id;
    }
}
