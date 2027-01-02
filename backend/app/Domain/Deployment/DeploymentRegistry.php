<?php

declare(strict_types=1);

namespace App\Domain\Deployment;

use App\Domain\Applications\Application;
use App\Domain\Applications\Environment;
use App\Domain\Audit\Audit;
use App\Domain\Ci\MachineIdentity;
use App\Domain\Maintenance\Refresh;
use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;

/** Enregistre ce qui a été déployé. Le niveau de preuve découle de l'appelant ; aucune requête ne peut le choisir (AC-21). */
final class DeploymentRegistry
{
    public function __construct(private readonly TenantContext $context, private readonly Audit $audit, private readonly Refresh $refresh) {}

    /** @param list<object> $resources */
    public function record(Application $application, string $environmentId, array $resources, ?string $version, ?string $deployedAt, ?MachineIdentity $machine): string
    {
        if ($application->archived_at !== null) {
            throw Problem::conflict('APPLICATION_ARCHIVED', 'Application archivée');
        }
        if (! Environment::query()->whereKey($environmentId)->where('application_id', $application->id)->exists()) {
            throw Problem::invalid(['environment' => ['environnement inconnu pour cette application']]);
        }
        $names = array_column($resources, 'component');
        if (count($names) !== count(array_unique($names))) {
            throw Problem::invalid(['resources' => ['un composant est cité deux fois']]);
        }
        $deployment = Deployment::create([
            'application_id' => $application->id, 'environment_id' => $environmentId, 'evidence' => $machine === null ? 'declared' : 'ci_attested', 'version' => $version,
            'user_id' => $machine === null ? Auth::id() : null, 'machine_token_id' => $machine?->tokenId, 'deployed_at' => $this->date($deployedAt),
        ]);
        foreach ($resources as $r) {
            $subject = isset($r->digest) ? 'image' : (isset($r->commit) ? 'commit' : 'removed');
            DB::table('deployment_resources')->insert([
                'organization_id' => $this->context->id(), 'deployment_id' => $deployment->id, 'component' => $r->component, 'subject' => $subject,
                'image' => $r->image ?? null, 'reference' => isset($r->digest) ? substr($r->digest, 7) : ($r->commit ?? null),
            ]);
        }
        $metadata = ['application_id' => $application->id, 'environment_id' => $environmentId, 'components' => count($resources)];
        $machine === null ? $this->audit->user('deployments.declared', 'deployment', $deployment->id, $metadata)
            : $this->audit->machine($machine->tokenId, 'deployments.attested', 'deployment', $deployment->id, $metadata);
        $this->refresh->mark($application->id);

        return $deployment->id;
    }

    /** Une date future masquerait tous les déploiements suivants. */
    private function date(?string $value): string
    {
        $row = DB::selectOne("SELECT COALESCE(?::timestamptz, clock_timestamp()) AS at, COALESCE(?::timestamptz > clock_timestamp() + interval '5 minutes', false) AS future", [$value, $value]);
        if ($row->future) {
            throw Problem::invalid(['deployed_at' => ['date dans le futur']]);
        }

        return $row->at;
    }
}
