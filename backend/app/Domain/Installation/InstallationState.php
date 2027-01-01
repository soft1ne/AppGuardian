<?php

declare(strict_types=1);

namespace App\Domain\Installation;

use Illuminate\Support\Facades\DB;

/** Après une restauration, l'installation reste fermée aux agents tant qu'un exploitant ne l'a pas contrôlée (ADR-031). */
final class InstallationState
{
    public function restored(): bool
    {
        // Ligne absente ou valeur inconnue : fermé par défaut.
        return DB::table('installation_state')->value('mode') !== 'normal';
    }

    public function open(): void
    {
        DB::update("UPDATE installation_state SET mode = 'normal', changed_at = clock_timestamp()");
    }
}
