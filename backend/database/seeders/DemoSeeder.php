<?php

declare(strict_types=1);

namespace Database\Seeders;

use App\Domain\Agents\AgentPool;
use App\Domain\Applications\Application;
use App\Domain\Applications\Environment;
use App\Domain\Identity\Directory;
use App\Domain\Identity\Role;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\Zone;
use Illuminate\Database\Seeder;
use RuntimeException;

/** Données SYNTHETIC : deux tenants. Refusé hors environnement local. Le mot de passe vient de l'environnement. */
final class DemoSeeder extends Seeder
{
    public function run(Directory $directory, TenantContext $context): void
    {
        $password = (string) getenv('GUARDIAN_DEMO_PASSWORD');
        if (! app()->environment('local') || strlen($password) < 12) {
            throw new RuntimeException('DemoSeeder exige APP_ENV=local et GUARDIAN_DEMO_PASSWORD (12 caractères minimum).');
        }
        foreach (['alpha', 'beta'] as $slug) {
            $owner = $directory->createUser("owner@{$slug}.example", $password);
            $viewer = $directory->createUser("viewer@{$slug}.example", $password);
            $security = $directory->createUser("security@{$slug}.example", $password);
            $id = $directory->createOrganization($slug, 'SYNTHETIC '.ucfirst($slug), $owner);
            $pool = $context->run($id, function () use ($directory, $viewer, $security): string {
                $directory->setMembership($viewer, Role::Viewer);
                $directory->setMembership($security, Role::Security);
                $zone = Zone::create(['name' => 'INT', 'network_mode' => 'restricted']);
                $pool = AgentPool::create(['zone_id' => $zone->id, 'name' => 'int-01', 'allowed_job_types' => ['diagnostic.ping', 'connection.verify', 'repository.scan']]);
                $app = Application::create(['slug' => 'portail', 'name' => 'Portail SYNTHETIC', 'criticality' => 'high']);
                Environment::create(['application_id' => $app->id, 'zone_id' => $zone->id, 'slug' => 'int', 'kind' => 'int']);

                return $pool->id;
            });
            $this->command->getOutput()->writeln("{$slug} organization={$id} pool={$pool}");
        }
    }
}
