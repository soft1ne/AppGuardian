<?php

declare(strict_types=1);

namespace App\Domain\Storage;

use App\Domain\Tenancy\TenantContext;
use Illuminate\Support\Facades\DB;

/** Durées de conservation d'une organisation (ADR-032). À appeler dans le contexte du tenant. */
final class Retention
{
    /** Bornes contrôlées aussi par la base. */
    public const array BOUNDS = ['report_days' => [7, 365], 'evidence_days' => [90, 3650]];

    private const array KINDS = ['inventory' => 'report_days', 'sbom' => 'evidence_days', 'change_set' => 'evidence_days', 'patch' => 'evidence_days'];

    public function __construct(private readonly TenantContext $context) {}

    /** @return array{report_days: int, evidence_days: int} */
    public function settings(): array
    {
        $row = DB::selectOne('SELECT report_days, evidence_days FROM retention_settings WHERE organization_id = ?', [$this->context->id()]);

        return ['report_days' => (int) ($row->report_days ?? config('guardian.retention.report_days')), 'evidence_days' => (int) ($row->evidence_days ?? config('guardian.retention.evidence_days'))];
    }

    /** La nouvelle durée vaut aussi pour les preuves déjà conservées, comptée depuis leur création. Retourne leur nombre. */
    public function configure(int $reportDays, int $evidenceDays): int
    {
        DB::statement(
            'INSERT INTO retention_settings (organization_id, report_days, evidence_days) VALUES (?, ?, ?)
             ON CONFLICT (organization_id) DO UPDATE SET report_days = EXCLUDED.report_days, evidence_days = EXCLUDED.evidence_days, updated_at = clock_timestamp()',
            [$this->context->id(), $reportDays, $evidenceDays],
        );
        $changed = 0;
        foreach (self::KINDS as $kind => $setting) {
            $changed += DB::update("UPDATE artifacts SET expires_at = created_at + make_interval(days => ?) WHERE state = 'ready' AND kind = ?", [$this->settings()[$setting], $kind]);
        }

        return $changed;
    }
}
