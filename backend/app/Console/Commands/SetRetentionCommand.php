<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Audit\Audit;
use App\Domain\Storage\Retention;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

final class SetRetentionCommand extends Command
{
    protected $signature = 'guardian:retention {organization : UUID} {--reports= : jours, inventaires détaillés (7 à 365)} {--evidence= : jours, SBOM et preuves (90 à 3650)}';

    protected $description = 'Affiche ou fixe les durées de conservation d\'une organisation';

    public function handle(Retention $retention, TenantContext $context, Audit $audit): int
    {
        $organization = (string) $this->argument('organization');
        if (! preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/D', $organization) || ! DB::table('tenant_registry')->where('organization_id', $organization)->exists()) {
            $this->error('Organisation inconnue.');

            return self::FAILURE;
        }
        $current = $context->run($organization, fn (): array => $retention->settings());
        $wanted = $current;
        foreach (['report_days' => 'reports', 'evidence_days' => 'evidence'] as $setting => $option) {
            $value = $this->option($option);
            if ($value === null) {
                continue;
            }
            [$min, $max] = Retention::BOUNDS[$setting];
            if (! preg_match('/^\d{1,4}$/D', (string) $value) || (int) $value < $min || (int) $value > $max) {
                $this->error("--{$option} : entre {$min} et {$max} jours.");

                return self::FAILURE;
            }
            $wanted[$setting] = (int) $value;
        }
        if ($wanted['evidence_days'] < $wanted['report_days']) {
            $this->error('Les preuves se conservent au moins aussi longtemps que les inventaires.');

            return self::FAILURE;
        }
        if ($this->option('reports') !== null || $this->option('evidence') !== null) {
            $changed = $context->run($organization, function () use ($retention, $audit, $organization, $wanted): int {
                $audit->system('organization.retention_set', 'organization', $organization, $wanted);

                return $retention->configure($wanted['report_days'], $wanted['evidence_days']);
            });
            $this->line("Échéance recalculée pour {$changed} preuve(s).");
        }
        $this->info("Inventaires : {$wanted['report_days']} jours. SBOM et preuves : {$wanted['evidence_days']} jours. La SBOM courante de chaque dépôt est gardée au-delà.");

        return self::SUCCESS;
    }
}
