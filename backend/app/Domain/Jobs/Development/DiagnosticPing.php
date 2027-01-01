<?php

declare(strict_types=1);

namespace App\Domain\Jobs\Development;

use App\Domain\Jobs\JobType;

/** DÉVELOPPEMENT UNIQUEMENT (ADR-020). Ce répertoire est retiré de l'image de production. */
final class DiagnosticPing
{
    public static function definition(): JobType
    {
        return new JobType('diagnostic.ping', 1, ['diagnostic.ping.v1'], 900, 'jobs/diagnostic.ping.v1.json', 'results/diagnostic.ping.v1.json');
    }
}
