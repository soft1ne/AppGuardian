<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Identity\Directory;
use App\Domain\Identity\Role;
use App\Domain\Identity\User;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

final class SetMemberCommand extends Command
{
    protected $signature = 'guardian:set-member {organization : UUID} {email} {role : owner|admin|security|maintainer|viewer}';

    protected $description = 'Crée un compte si nécessaire et fixe son rôle dans une organisation';

    public function handle(Directory $directory, TenantContext $context): int
    {
        $role = Role::tryFrom((string) $this->argument('role'));
        $organization = (string) $this->argument('organization');
        $email = User::normalizeEmail((string) $this->argument('email'));
        if ($role === null || filter_var($email, FILTER_VALIDATE_EMAIL) === false
            || ! preg_match('/^[0-9a-f-]{36}$/', $organization) || ! DB::table('tenant_registry')->where('organization_id', $organization)->exists()) {
            $this->error('Organisation, e-mail ou rôle invalide.');

            return self::FAILURE;
        }
        $user = User::query()->where('email', $email)->first();
        if ($user === null) {
            $password = (string) $this->secret('Mot de passe du nouveau compte (12 caractères minimum)');
            if (mb_strlen($password) < 12) {
                $this->error('Mot de passe trop court.');

                return self::FAILURE;
            }
            $user = $directory->createUser($email, $password);
        }
        $context->run($organization, fn () => $directory->setMembership($user, $role));
        $this->info('Rôle enregistré.');

        return self::SUCCESS;
    }
}
