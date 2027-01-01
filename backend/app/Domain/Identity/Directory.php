<?php

declare(strict_types=1);

namespace App\Domain\Identity;

use App\Domain\Audit\Audit;
use App\Domain\Tenancy\Organization;
use App\Domain\Tenancy\TenantContext;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** Comptes, organisations et appartenances. */
final class Directory
{
    public function __construct(private readonly TenantContext $context, private readonly Audit $audit) {}

    /** @return list<array{id: string, slug: string, name: string, role: string}> */
    public function organizationsOf(User $user): array
    {
        return $this->context->asUser($user->id, fn () => array_map(fn (object $row) => (array) $row, DB::select(
            "SELECT o.id, o.slug, o.name, m.role FROM memberships m JOIN organizations o ON o.id = m.organization_id
             WHERE o.status = 'active' ORDER BY o.name, o.id",
        )));
    }

    public function createUser(string $email, #[\SensitiveParameter] string $password): User
    {
        return User::create(['email' => User::normalizeEmail($email), 'password_hash' => $password]);
    }

    public function createOrganization(string $slug, string $name, User $owner): string
    {
        $id = (string) Str::uuid7();
        $this->context->run($id, function () use ($id, $slug, $name, $owner): void {
            Organization::create(['id' => $id, 'slug' => $slug, 'name' => $name]);
            $this->setMembership($owner, Role::Owner);
            $this->audit->system('organization.created', 'organization', $id);
        });

        return $id;
    }

    /** À appeler dans le contexte du tenant. */
    public function setMembership(User $user, Role $role): void
    {
        DB::table('memberships')->upsert(
            [['organization_id' => $this->context->id(), 'user_id' => $user->id, 'role' => $role->value, 'updated_at' => now()]],
            ['organization_id', 'user_id'], ['role', 'updated_at'],
        );
        $this->audit->system('membership.set', 'user', $user->id, ['role' => $role->value]);
    }
}
