<?php

declare(strict_types=1);

namespace App\Domain\Entitlements;

use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Closure;
use Illuminate\Support\Facades\DB;

/** Seul endroit qui refuse pour un motif commercial. À appeler dans le contexte du tenant. */
final class EntitlementGate
{
    public function __construct(private readonly Entitlements $entitlements, private readonly TenantContext $context) {}

    public function require(Feature $feature): void
    {
        if (! $this->entitlements->allows($feature)) {
            throw self::refused("Fonction non comprise dans votre licence : {$feature->value}");
        }
    }

    /** @param Closure(): int $used compte exact, fait sous verrou pour que deux ajouts simultanés ne dépassent pas la limite */
    public function room(Limit $limit, Closure $used): void
    {
        if (! $this->available($limit, $used)) {
            throw self::refused("Limite de votre licence atteinte : {$limit->value}");
        }
    }

    /** @param Closure(): int $used */
    public function available(Limit $limit, Closure $used): bool
    {
        $max = $this->entitlements->limit($limit);
        if ($max === null) {
            return true;
        }
        DB::select("SELECT pg_advisory_xact_lock(hashtextextended('entitlement:' || ?, 0))", ["{$limit->value}:{$this->context->id()}"]);

        return $used() < $max;
    }

    private static function refused(string $detail): Problem
    {
        return new Problem(402, 'ENTITLEMENT_REQUIRED', 'Licence insuffisante', $detail);
    }
}
