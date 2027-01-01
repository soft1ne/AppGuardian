<?php

declare(strict_types=1);

namespace App\Domain\Storage;

use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Illuminate\Support\Facades\DB;

/**
 * Espace occupé par les artefacts d'une organisation. La réservation est une seule instruction conditionnelle :
 * des envois simultanés ne peuvent pas dépasser ensemble la limite. À appeler dans le contexte du tenant.
 */
final class StorageQuota
{
    public function __construct(private readonly TenantContext $context) {}

    public function reserve(int $bytes): void
    {
        $this->ensure();
        if (DB::update('UPDATE organization_storage SET used_bytes = used_bytes + ?, updated_at = clock_timestamp() WHERE organization_id = ? AND used_bytes + ? <= quota_bytes', [$bytes, $this->context->id(), $bytes]) === 0) {
            throw Problem::conflict('STORAGE_QUOTA_EXCEEDED', 'Quota de stockage de l\'organisation atteint');
        }
    }

    public function release(int $bytes): void
    {
        DB::update('UPDATE organization_storage SET used_bytes = used_bytes - ?, updated_at = clock_timestamp() WHERE organization_id = ?', [$bytes, $this->context->id()]);
    }

    /** @return array{used_bytes: int, quota_bytes: int} */
    public function usage(): array
    {
        $row = DB::selectOne('SELECT used_bytes, quota_bytes FROM organization_storage WHERE organization_id = ?', [$this->context->id()]);

        return ['used_bytes' => (int) ($row->used_bytes ?? 0), 'quota_bytes' => (int) ($row->quota_bytes ?? config('guardian.storage.default_quota_bytes'))];
    }

    /** Une limite inférieure à l'occupation est acceptée : elle bloque les nouveaux envois sans rien effacer. */
    public function setLimit(int $bytes): void
    {
        $this->ensure();
        DB::update('UPDATE organization_storage SET quota_bytes = ?, updated_at = clock_timestamp() WHERE organization_id = ?', [$bytes, $this->context->id()]);
    }

    /** Première utilisation : l'occupation part des artefacts déjà enregistrés. */
    private function ensure(): void
    {
        DB::insert(
            "INSERT INTO organization_storage (organization_id, quota_bytes, used_bytes)
             SELECT ?, ?, COALESCE(sum(size_bytes), 0) FROM artifacts WHERE state <> 'expired'
             HAVING NOT EXISTS (SELECT FROM organization_storage WHERE organization_id = ?)
             ON CONFLICT (organization_id) DO NOTHING",
            [$this->context->id(), (int) config('guardian.storage.default_quota_bytes'), $this->context->id()],
        );
    }
}
