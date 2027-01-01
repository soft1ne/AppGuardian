<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Identity\Directory;
use App\Domain\Identity\User;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

final class BootstrapAdminCommand extends Command
{
    protected $signature = 'guardian:bootstrap-admin';

    protected $description = 'Crée interactivement la première organisation et son propriétaire (usage initial unique)';

    public function handle(Directory $directory): int
    {
        if (User::query()->exists()) {
            $this->error('Installation déjà initialisée : commande refusée.');

            return self::FAILURE;
        }
        $email = (string) $this->ask('Adresse e-mail du propriétaire');
        $slug = (string) $this->ask('Identifiant court de l\'organisation (a-z, 0-9, -)');
        $name = (string) $this->ask('Nom de l\'organisation');
        $password = (string) $this->secret('Mot de passe (12 caractères minimum)');
        if (filter_var($email, FILTER_VALIDATE_EMAIL) === false || ! preg_match('/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/', $slug) || trim($name) === '') {
            $this->error('E-mail, identifiant ou nom invalide.');

            return self::FAILURE;
        }
        if (mb_strlen($password) < 12 || $password !== (string) $this->secret('Confirmation')) {
            $this->error('Mot de passe trop court ou confirmation différente.');

            return self::FAILURE;
        }
        // L'utilisateur est global et l'organisation est tenant : deux transactions. En cas d'échec de la
        // seconde, la clé étrangère n'étant pas créée, le compte est inutilisable et sera désactivé.
        $user = $directory->createUser($email, $password);
        try {
            $id = $directory->createOrganization($slug, $name, $user);
        } catch (\Throwable $e) {
            DB::table('users')->where('id', $user->id)->update(['status' => 'disabled']);
            throw $e;
        }
        $this->info("Organisation {$id} créée.");

        return self::SUCCESS;
    }
}
