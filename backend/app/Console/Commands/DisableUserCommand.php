<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Audit\Audit;
use App\Domain\Identity\Directory;
use App\Domain\Identity\User;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

/** Réponse à la compromission d'un compte : effet immédiat sur les sessions ouvertes. */
final class DisableUserCommand extends Command
{
    protected $signature = 'guardian:disable-user {email} {--undo : réactive le compte et affiche ses droits} {--new-password : avec --undo, impose un nouveau mot de passe}';

    protected $description = 'Désactive un compte, ferme ses sessions et révoque ses jetons d\'enrôlement non utilisés';

    public function handle(Directory $directory, TenantContext $context, Audit $audit): int
    {
        $user = User::query()->where('email', User::normalizeEmail((string) $this->argument('email')))->first();
        if ($user === null) {
            $this->error('Compte inconnu.');

            return self::FAILURE;
        }
        $undo = (bool) $this->option('undo');
        $change = ['status' => $undo ? 'active' : 'disabled'];
        if ($undo && $this->option('new-password')) {
            $password = (string) $this->secret('Nouveau mot de passe (12 caractères minimum)');
            if (mb_strlen($password) < 12 || $password !== $this->secret('Confirmation')) {
                $this->error('Mot de passe trop court ou confirmation différente : compte laissé désactivé.');

                return self::FAILURE;
            }
            $change['password_hash'] = $password;
        }
        $user->forceFill($change)->save();
        DB::table('sessions')->where('user_id', $user->id)->delete();
        foreach ($directory->organizationsOf($user) as $organization) {
            if ($undo) {
                $this->line("Droits rendus : {$organization['role']} sur {$organization['slug']}");
            }
            $context->run($organization['id'], function () use ($user, $undo, $audit): void {
                if (! $undo) {
                    DB::update('UPDATE enrollment_tokens SET revoked_at = clock_timestamp() WHERE created_by = ? AND used_at IS NULL AND revoked_at IS NULL', [$user->id]);
                }
                $audit->system($undo ? 'user.enabled' : 'user.disabled', 'user', $user->id);
            });
        }
        $this->info($undo ? 'Compte réactivé.' : 'Compte désactivé, sessions fermées.');

        return self::SUCCESS;
    }
}
