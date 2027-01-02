<?php

declare(strict_types=1);

namespace App\Domain\Entitlements;

/** Fonctions qu'une licence pourra accorder (ADR-044). Ce ne sont pas des permissions. */
enum Feature: string
{
    case Remediation = 'remediation';
    case GitPublication = 'git_publication';
}
