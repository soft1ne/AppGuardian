<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Audit\Audit;
use App\Domain\Installation\InstallationState;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

/** Dernière étape d'une restauration : montre ce qui va redevenir actif, puis rouvre l'installation aux agents (ADR-031). */
final class RestoreCompleteCommand extends Command
{
    protected $signature = 'guardian:restore-complete';

    protected $description = 'Contrôle l\'état après restauration, puis rouvre l\'installation aux agents (interactif, audité)';

    public function handle(InstallationState $state, TenantDirectory $tenants, TenantContext $context, Audit $audit): int
    {
        if (! $state->restored()) {
            $this->info('Aucune restauration en attente de contrôle.');

            return self::SUCCESS;
        }
        $problems = 0;
        $reviewed = $tenants->each('restore_review', function (string $organizationId) use (&$problems): int {
            $row = DB::selectOne("SELECT o.slug,
                (SELECT count(*) FROM jobs WHERE status IN ('pending', 'leased', 'running', 'retry_wait')) AS jobs,
                (SELECT count(*) FROM agent_credentials WHERE revoked_at IS NULL AND expires_at > clock_timestamp()) AS credentials,
                (SELECT count(*) FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.role = 'owner' AND u.status = 'active') AS owners,
                (SELECT count(*) FROM memberships m JOIN users u ON u.id = m.user_id WHERE u.status = 'active') AS members
                FROM organizations o WHERE o.id = ?", [$organizationId]);
            $this->line("{$row->slug} : {$row->owners} propriétaire(s) actif(s), {$row->members} compte(s) ouvert(s), {$row->jobs} mission(s) qui reprendront, {$row->credentials} agent(s) encore admis");
            $problems += (int) $row->credentials + ($row->owners > 0 ? 0 : 1);

            return 1;
        });
        // Une organisation illisible compte comme un refus, jamais comme un contrôle réussi.
        if ($problems > 0 || $reviewed !== DB::table('tenant_registry')->count()) {
            $this->error('Refusé : chaque organisation doit avoir un propriétaire actif (guardian:recover-admin) et aucun ancien agent admis (after-restore.sql).');

            return self::FAILURE;
        }
        if (! $this->input->isInteractive() || $this->ask('Saisissez ROUVRIR pour admettre de nouveau les agents') !== 'ROUVRIR') {
            $this->error('Non confirmé : l\'installation reste fermée aux agents.');

            return self::FAILURE;
        }
        $state->open();
        $tenants->each('restore_completed', function (string $organizationId) use ($audit): int {
            $audit->system('installation.reopened', 'organization', $organizationId);

            return 1;
        });
        $this->info('Installation rouverte. Réenregistrer maintenant chaque agent.');

        return self::SUCCESS;
    }
}
