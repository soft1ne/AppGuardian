<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Audit\Audit;
use App\Domain\Identity\Directory;
use App\Domain\Identity\Role;
use App\Domain\Identity\User;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

/**
 * Rend l'accès au propriétaire d'une organisation : après une restauration, ou si son mot de passe est perdu (ADR-031).
 * La preuve exigée est l'accès à la machine hôte. Aucune route HTTP ne fait la même chose, et la commande ne donne aucun droit nouveau.
 */
final class RecoverAdminCommand extends Command
{
    protected $signature = 'guardian:recover-admin {email : propriétaire existant}';

    protected $description = 'Rend l\'accès à un propriétaire existant, avec un nouveau mot de passe (interactif, audité)';

    public function handle(Directory $directory, TenantContext $context, Audit $audit): int
    {
        if (! $this->input->isInteractive()) {
            return $this->refuse('Commande interactive seulement : le mot de passe ne doit figurer ni en argument ni dans un script.');
        }
        $user = User::query()->where('email', User::normalizeEmail((string) $this->argument('email')))->first();
        $owned = $user === null ? [] : array_values(array_filter($directory->organizationsOf($user), fn (array $o): bool => $o['role'] === Role::Owner->value));
        if ($user === null || $owned === []) {
            return $this->refuse('Aucun propriétaire ne correspond. Cette commande ne crée ni compte ni droit.');
        }
        $this->warn('Organisations concernées : '.implode(', ', array_column($owned, 'slug')));
        if (! in_array($this->ask('Recopiez l\'identifiant de l\'une d\'elles pour confirmer'), array_column($owned, 'slug'), true)) {
            return $this->refuse('Confirmation différente : rien n\'a changé.');
        }
        $reason = trim((string) $this->ask('Motif, conservé dans l\'audit'));
        if (mb_strlen($reason) < 5 || mb_strlen($reason) > 200) {
            return $this->refuse('Motif obligatoire, de 5 à 200 caractères : rien n\'a changé.');
        }
        $password = (string) $this->secret('Nouveau mot de passe (12 caractères minimum)');
        if (mb_strlen($password) < 12 || $password !== (string) $this->secret('Confirmation')) {
            return $this->refuse('Mot de passe trop court ou confirmation différente : rien n\'a changé.');
        }
        DB::transaction(function () use ($user, $password): void {
            $user->forceFill(['status' => 'active', 'password_hash' => $password])->save();
            DB::table('sessions')->where('user_id', $user->id)->delete();
        });
        foreach ($directory->organizationsOf($user) as $organization) {
            $context->run($organization['id'], function () use ($user, $audit, $reason): void {
                DB::update('UPDATE enrollment_tokens SET revoked_at = clock_timestamp() WHERE created_by = ? AND used_at IS NULL AND revoked_at IS NULL', [$user->id]);
                $audit->system('user.admin_recovered', 'user', $user->id, ['reason' => $reason]);
            });
            $this->line("Droits rendus : {$organization['role']} sur {$organization['slug']}");
        }
        $this->info('Accès rendu. Les anciennes sessions et les jetons d\'enrôlement non utilisés de ce compte sont fermés.');

        return self::SUCCESS;
    }

    private function refuse(string $message): int
    {
        $this->error($message);

        return self::FAILURE;
    }
}
