<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Agents\Enrollment;
use App\Domain\Identity\Role;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Testing\PendingCommand;
use Tests\Support\Tenant;
use Tests\Support\World;
use Tests\TestCase;

/** ADR-031 : installation fermée après restauration, récupération du propriétaire, réouverture contrôlée. */
final class RestoreTest extends TestCase
{
    private const string NEW = 'SYNTHETIC-password-2';

    private Tenant $a;

    protected function setUp(): void
    {
        parent::setUp();
        $this->a = $this->world->tenant('alpha');
    }

    /** Le vrai script livré à l'exploitant, sans ses commandes psql. */
    private function neutralize(): void
    {
        $sql = (string) file_get_contents(base_path('../deploy/scripts/after-restore.sql'));
        World::root()->unprepared((string) preg_replace('/^\\\\set .*$/m', '', $sql));
    }

    private function login(string $email, string $password): int
    {
        return $this->postJson('/api/v1/auth/login', ['email' => $email, 'password' => $password])->status();
    }

    private function recover(string $email, string $slug = 'alpha'): PendingCommand
    {
        return $this->artisan('guardian:recover-admin', ['email' => $email])
            ->expectsQuestion('Recopiez l\'identifiant de l\'une d\'elles pour confirmer', $slug);
    }

    private function granted(string $email): void
    {
        $this->recover($email)->expectsQuestion('Motif, conservé dans l\'audit', 'restauration du 1er janvier')
            ->expectsQuestion('Nouveau mot de passe (12 caractères minimum)', self::NEW)->expectsQuestion('Confirmation', self::NEW)
            ->expectsOutputToContain('owner sur alpha')->assertSuccessful();
    }

    public function test_restored_installation_refuses_agents_until_reviewed(): void
    {
        $agent = $this->world->agent($this->a);
        $this->world->job($this->a);
        $auth = ['Authorization' => 'Bearer '.$agent['token']];
        $beat = ['version' => '1', 'capabilities' => ['diagnostic.ping.v1'], 'capacity' => 1, 'active_attempts' => []];
        $this->postJson('/api/v1/agents/heartbeat', $beat, $auth)->assertOk();
        $this->neutralize();
        // Même une identité de nouveau valide ou un jeton d'enrôlement émis après coup restent sans effet.
        World::root()->update('UPDATE agent_credentials SET revoked_at = NULL');
        $token = $this->world->in($this->a->id, fn () => app(Enrollment::class)->issueToken($this->a->poolId, 600, null))['token'];
        foreach ([['heartbeat', $beat], ['jobs/claim', ['capacity' => 1, 'job_types' => ['diagnostic.ping'], 'capabilities' => ['diagnostic.ping.v1'], 'supported_schema_versions' => [1], 'wait_seconds' => 0]],
            ['enroll', ['enrollment_token' => $token, 'name' => 'x', 'protocol_version' => 1, 'version' => '1', 'capabilities' => []]]] as [$path, $body]) {
            $this->postJson("/api/v1/agents/{$path}", $body, $auth)->assertStatus(503)->assertJsonPath('code', 'INSTALLATION_RESTORED')->assertHeader('Retry-After', '60');
        }
        self::assertSame('pending', World::root()->selectOne('SELECT status FROM jobs')->status);

        // Refus tant qu'un propriétaire manque ou qu'un ancien agent est admis, puis sans la confirmation exacte.
        $this->artisan('guardian:restore-complete')->assertFailed();
        $this->granted($this->a->owner->email);
        $this->artisan('guardian:restore-complete')->assertFailed();
        World::root()->update('UPDATE agent_credentials SET revoked_at = clock_timestamp()');
        $this->artisan('guardian:restore-complete')->expectsQuestion('Saisissez ROUVRIR pour admettre de nouveau les agents', 'oui')->assertFailed();
        self::assertSame(1, Artisan::call('guardian:restore-complete', ['--no-interaction' => true]));
        $this->postJson('/api/v1/agents/heartbeat', $beat, $auth)->assertStatus(503);
        $this->artisan('guardian:restore-complete')->expectsQuestion('Saisissez ROUVRIR pour admettre de nouveau les agents', 'ROUVRIR')->assertSuccessful();
        $this->postJson('/api/v1/agents/heartbeat', $beat, $auth)->assertStatus(401); // ancienne identité : réenrôlement obligatoire
        $fresh = $this->world->agent($this->a, name: 'nouveau');
        $this->postJson('/api/v1/agents/heartbeat', $beat, ['Authorization' => 'Bearer '.$fresh['token']])->assertOk();
        self::assertSame(1, (int) World::root()->selectOne("SELECT count(*) AS n FROM audit_logs WHERE action = 'installation.reopened'")->n);
    }

    public function test_an_organization_without_owner_keeps_the_installation_closed(): void
    {
        $this->world->tenant('beta');
        $this->neutralize();
        $this->granted($this->a->owner->email);
        $this->artisan('guardian:restore-complete')->expectsOutputToContain('beta : 0 propriétaire')->assertFailed();
    }

    public function test_a_missing_state_row_is_treated_as_restored(): void
    {
        $agent = $this->world->agent($this->a);
        World::root()->delete('DELETE FROM installation_state');
        try {
            $this->postJson('/api/v1/agents/heartbeat', ['version' => '1', 'capabilities' => [], 'capacity' => 1, 'active_attempts' => []], ['Authorization' => 'Bearer '.$agent['token']])->assertStatus(503);
        } finally {
            World::root()->insert('INSERT INTO installation_state DEFAULT VALUES');
        }
    }

    public function test_recovery_restores_only_an_existing_owner_and_closes_everything_else(): void
    {
        $owner = $this->a->owner->email;
        $viewer = $this->world->member($this->a, Role::Viewer)->email;
        $admin = $this->world->member($this->a, Role::Admin)->email;
        $this->neutralize();
        self::assertSame(401, $this->login($owner, World::PASSWORD));
        foreach ([$viewer, $admin, 'inconnu@alpha.example'] as $email) {
            $this->artisan('guardian:recover-admin', ['email' => $email])->expectsOutputToContain('Aucun propriétaire')->assertFailed();
        }
        self::assertSame(1, Artisan::call('guardian:recover-admin', ['email' => $owner, '--no-interaction' => true]));
        $this->recover($owner, 'beta')->assertFailed();
        $this->recover($owner)->expectsQuestion('Motif, conservé dans l\'audit', 'x')->assertFailed();
        $this->recover($owner)->expectsQuestion('Motif, conservé dans l\'audit', 'motif valable')
            ->expectsQuestion('Nouveau mot de passe (12 caractères minimum)', self::NEW)->expectsQuestion('Confirmation', 'autre chose 12')->assertFailed();
        self::assertSame('disabled', World::root()->selectOne('SELECT status FROM users WHERE email = ?', [$owner])->status);

        $this->granted($owner);
        self::assertSame([401, 401], [$this->login($owner, World::PASSWORD), $this->login($viewer, World::PASSWORD)]);
        self::assertSame(200, $this->login($owner, self::NEW));
        $audit = World::root()->selectOne("SELECT metadata::text AS d FROM audit_logs WHERE action = 'user.admin_recovered'")->d;
        self::assertStringContainsString('restauration du 1er janvier', $audit);
        self::assertStringNotContainsString(self::NEW, $audit);
    }
}
