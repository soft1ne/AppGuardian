<?php

declare(strict_types=1);

namespace App\Console\Commands\Development;

use App\Domain\Jobs\JobFactory;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Console\Command;

/** DÉVELOPPEMENT UNIQUEMENT (ADR-020) : absent de l'image de production. */
final class PingCommand extends Command
{
    protected $signature = 'guardian:dev:ping {organization} {pool} {--work=0} {--count=1}';

    protected $description = '[DEV] Crée des missions diagnostic.ping';

    public function handle(JobFactory $jobs, TenantContext $context): int
    {
        for ($i = 0; $i < (int) $this->option('count'); $i++) {
            $this->line($context->run((string) $this->argument('organization'), fn () => $jobs->create(
                (string) $this->argument('pool'), 'diagnostic.ping',
                (object) ['nonce' => 'SYNTHETIC_'.bin2hex(random_bytes(12)), 'work_seconds' => (int) $this->option('work')],
            )));
        }

        return self::SUCCESS;
    }
}
