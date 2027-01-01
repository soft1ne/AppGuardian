<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Audit\Audit;
use App\Domain\Storage\StorageQuota;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

final class SetStorageQuotaCommand extends Command
{
    protected $signature = 'guardian:storage-quota {organization : UUID} {mebibytes? : nouvelle limite en Mio ; sans valeur, affiche l\'occupation}';

    protected $description = 'Affiche ou fixe la limite de stockage des artefacts d\'une organisation';

    public function handle(StorageQuota $quota, TenantContext $context, Audit $audit): int
    {
        $organization = (string) $this->argument('organization');
        $limit = $this->argument('mebibytes');
        if (! preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/D', $organization) || ! DB::table('tenant_registry')->where('organization_id', $organization)->exists()
            || ($limit !== null && ! preg_match('/^\d{1,9}$/D', $limit))) {
            $this->error('Organisation ou limite invalide.');

            return self::FAILURE;
        }
        $usage = $context->run($organization, function () use ($quota, $audit, $organization, $limit): array {
            if ($limit !== null) {
                $quota->setLimit((int) $limit * 1048576);
                $audit->system('organization.storage_quota_set', 'organization', $organization, ['mebibytes' => (int) $limit]);
            }

            return $quota->usage();
        });
        $this->info(sprintf('%.1f Mio utilisés sur %.1f Mio', $usage['used_bytes'] / 1048576, $usage['quota_bytes'] / 1048576));

        return self::SUCCESS;
    }
}
