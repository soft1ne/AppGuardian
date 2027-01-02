<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Remediation\Control;
use Illuminate\Console\Command;

/** Arrêt d'urgence des corrections pour toute l'installation (ADR-037). Sans confirmation : en urgence, arrêter est toujours permis. */
final class StopRemediationsCommand extends Command
{
    protected $signature = 'guardian:remediations {action : stop ou resume} {--reason= : motif, obligatoire pour stop}';

    protected $description = 'Arrête ou reprend les corrections et publications de toutes les organisations (audité)';

    public function handle(Control $control): int
    {
        $action = $this->argument('action');
        $reason = trim((string) $this->option('reason'));
        if (! in_array($action, ['stop', 'resume'], true) || ($action === 'stop' && ($reason === '' || mb_strlen($reason) > 500))) {
            $this->error('Usage : guardian:remediations stop --reason="motif" (500 caractères au plus), ou guardian:remediations resume');

            return self::FAILURE;
        }
        $cancelled = $control->setInstallation($action === 'stop' ? $reason : null);
        $this->info($action === 'stop' ? "Corrections arrêtées partout. Missions annulées : {$cancelled}. L'analyse continue." : 'Corrections de nouveau permises, sauf dans les organisations qui les ont arrêtées elles-mêmes.');

        return self::SUCCESS;
    }
}
