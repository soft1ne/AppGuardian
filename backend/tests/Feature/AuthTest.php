<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\Identity\Role;
use Illuminate\Support\Facades\DB;
use Tests\Support\World;
use Tests\TestCase;

final class AuthTest extends TestCase
{
    public function test_login_me_logout(): void
    {
        $a = $this->world->tenant('alpha');
        $this->world->tenant('beta');
        $this->postJson('/api/v1/auth/login', ['email' => ' OWNER@alpha.example', 'password' => World::PASSWORD])->assertStatus(422);
        $login = $this->postJson('/api/v1/auth/login', ['email' => 'OWNER@alpha.example', 'password' => World::PASSWORD])->assertOk()
            ->assertJsonPath('data.organizations', [['id' => $a->id, 'slug' => 'alpha', 'name' => 'Alpha', 'role' => 'owner']]);
        $cookie = collect($login->headers->getCookies())->first(fn ($c) => $c->getName() === 'guardian_session');
        self::assertTrue($cookie->isSecure() && $cookie->isHttpOnly() && $cookie->getSameSite() === 'strict');
        $this->getJson('/api/v1/me')->assertOk()->assertJsonPath('data.user.email', 'owner@alpha.example');
        $this->getJson('/api/v1/organizations')->assertOk()->assertJsonCount(1, 'data');
        $this->postJson('/api/v1/auth/logout')->assertNoContent();
        $this->app['auth']->forgetGuards();
        $this->getJson('/api/v1/me')->assertUnauthorized();
    }

    public function test_failures_are_generic(): void
    {
        $a = $this->world->tenant('alpha');
        DB::table('users')->where('id', $this->world->member($a, Role::Viewer)->id)->update(['status' => 'disabled', 'email' => 'disabled@alpha.example']);
        $bodies = [];
        foreach (['owner@alpha.example' => 'faux', 'inconnu@alpha.example' => 'faux', 'disabled@alpha.example' => World::PASSWORD] as $email => $password) {
            $bodies[] = collect($this->postJson('/api/v1/auth/login', ['email' => $email, 'password' => $password])->assertStatus(401)->json())->except('request_id')->all();
        }
        self::assertSame($bodies[0], $bodies[1]);
        self::assertSame($bodies[0], $bodies[2]);
    }

    public function test_login_is_rate_limited(): void
    {
        $this->world->tenant('alpha');
        for ($i = 0; $i < 5; $i++) {
            $this->postJson('/api/v1/auth/login', ['email' => 'owner@alpha.example', 'password' => 'faux'])->assertStatus(401);
        }
        $this->postJson('/api/v1/auth/login', ['email' => 'owner@alpha.example', 'password' => World::PASSWORD])->assertStatus(429)->assertJsonPath('code', 'RATE_LIMITED')->assertHeader('Retry-After');
    }

    public function test_csrf_is_enforced_outside_unit_test_mode(): void
    {
        $this->world->tenant('alpha');
        $this->app['env'] = 'production';
        $body = ['email' => 'owner@alpha.example', 'password' => World::PASSWORD];
        $this->postJson('/api/v1/auth/login', $body)->assertStatus(403)->assertJsonPath('code', 'CSRF_INVALID');
        $this->postJson('/api/v1/auth/login', $body, ['Sec-Fetch-Site' => 'cross-site'])->assertStatus(403);
        $this->postJson('/api/v1/auth/login', $body, ['Sec-Fetch-Site' => 'same-site'])->assertStatus(403);
        $this->postJson('/api/v1/auth/login', $body, ['Sec-Fetch-Site' => 'same-origin'])->assertOk();
    }

    public function test_no_other_origin_may_read_the_api(): void
    {
        $response = $this->getJson('/api/v1/me', ['Origin' => 'https://evil.example']);
        self::assertFalse($response->headers->has('Access-Control-Allow-Origin'));
    }

    public function test_malformed_requests(): void
    {
        $json = ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json'];
        $this->call('POST', '/api/v1/auth/login', [], [], [], $json, '{"email":')->assertStatus(400)->assertJsonPath('code', 'INVALID_JSON');
        $this->call('POST', '/api/v1/auth/login', [], [], [], ['CONTENT_TYPE' => 'text/plain'], 'x')->assertStatus(415);
        $this->postJson('/api/v1/auth/login', ['email' => 'a@b.example', 'password' => 'x', 'admin' => true])->assertStatus(422);
        $this->getJson('/api/v1/inexistant')->assertStatus(404)->assertJsonPath('code', 'NOT_FOUND');
        $this->deleteJson('/api/v1/me')->assertStatus(405);
    }

    public function test_disabled_account_loses_its_open_session(): void
    {
        $tenant = $this->world->tenant('alpha');
        config(['session.driver' => 'database']);
        $this->postJson('/api/v1/auth/login', ['email' => $tenant->owner->email, 'password' => World::PASSWORD])->assertOk();
        $this->app['auth']->forgetGuards();
        $this->getJson('/api/v1/me')->assertOk();
        $this->artisan('guardian:disable-user', ['email' => $tenant->owner->email])->assertSuccessful();
        foreach (['/api/v1/me', $tenant->url('applications')] as $url) {
            $this->app['auth']->forgetGuards();
            $this->getJson($url)->assertUnauthorized();
        }
        self::assertSame(0, DB::table('sessions')->where('user_id', $tenant->owner->id)->count());
        self::assertSame(1, (int) World::root()->selectOne("SELECT count(*) AS n FROM audit_logs WHERE action = 'user.disabled'")->n);
    }

    /** Après une restauration, l'ancien mot de passe peut être celui qui avait fui. */
    public function test_account_is_reopened_with_a_new_password_only(): void
    {
        $tenant = $this->world->tenant('alpha');
        $email = $tenant->owner->email;
        $login = fn (string $password): int => $this->postJson('/api/v1/auth/login', ['email' => $email, 'password' => $password])->getStatusCode();
        $this->artisan('guardian:disable-user', ['email' => $email])->assertSuccessful();
        $reopen = fn (string $first) => $this->artisan('guardian:disable-user', ['email' => $email, '--undo' => true, '--new-password' => true])
            ->expectsQuestion('Nouveau mot de passe (12 caractères minimum)', $first);
        $reopen('court')->assertFailed();
        $reopen('SYNTHETIC-nouveau')->expectsQuestion('Confirmation', 'SYNTHETIC-autre')->assertFailed();
        self::assertNotSame(200, $login(World::PASSWORD));
        $reopen('SYNTHETIC-nouveau')->expectsQuestion('Confirmation', 'SYNTHETIC-nouveau')->expectsOutputToContain('owner sur alpha')->assertSuccessful();
        self::assertNotSame(200, $login(World::PASSWORD));
        self::assertSame(200, $login('SYNTHETIC-nouveau'));
    }
}
