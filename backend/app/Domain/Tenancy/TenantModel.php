<?php

declare(strict_types=1);

namespace App\Domain\Tenancy;

use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Database\Eloquent\Model;

/**
 * Base des entités tenant. Le filtre applicatif double la RLS ; il ne la remplace pas.
 *
 * @property string $id
 * @property string $organization_id
 */
abstract class TenantModel extends Model
{
    use HasUuids;

    protected $guarded = [];

    protected $dateFormat = 'Y-m-d H:i:s.uP';

    protected static function booted(): void
    {
        static::addGlobalScope('tenant', function (Builder $query): void {
            $query->where($query->getModel()->qualifyColumn('organization_id'), app(TenantContext::class)->id());
        });
        static::creating(function (TenantModel $model): void {
            $model->setAttribute('organization_id', app(TenantContext::class)->id());
        });
    }
}
