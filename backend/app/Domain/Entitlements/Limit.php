<?php

declare(strict_types=1);

namespace App\Domain\Entitlements;

enum Limit: string
{
    case Applications = 'applications';
    case Agents = 'agents';
    case ConcurrentJobs = 'concurrent_jobs';
}
