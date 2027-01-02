<?php

declare(strict_types=1);

namespace Tests;

use App\Infrastructure\Contracts\Contracts;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Foundation\Testing\TestCase as BaseTestCase;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Facades\Route;
use Illuminate\Testing\TestResponse;
use Tests\Support\World;

/**
 * Vrai PostgreSQL, rôle guardian_app, transactions réellement validées (aucune transaction englobante,
 * qui masquerait les fuites de contexte). Toute réponse de l'API est confrontée au contrat OpenAPI.
 */
abstract class TestCase extends BaseTestCase
{
    private static bool $migrated = false;

    protected World $world;

    protected function setUp(): void
    {
        parent::setUp();
        $base = config('database.connections.pgsql');
        // « root » : superutilisateur de test, pour préparer et observer hors RLS. Jamais utilisé par le code applicatif.
        config(['database.connections.root' => ['username' => 'guardian_bootstrap', 'password' => env('GUARDIAN_BOOTSTRAP_PASSWORD')] + $base]);
        if (! self::$migrated) {
            // Base de test uniquement : repart d'un schéma vierge, fonctions comprises.
            self::assertMatchesRegularExpression('/^guardian_test(_\d)?$/D', $base['database']);
            DB::connection('root')->unprepared('DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION guardian_migrator; GRANT USAGE ON SCHEMA public TO guardian_app');
            $this->asMigrator(fn () => Artisan::call('migrate', ['--force' => true]));
            self::$migrated = true;
        }
        DB::connection('root')->statement('TRUNCATE organizations, users, sessions CASCADE');
        DB::connection('root')->statement("UPDATE installation_state SET mode = 'normal'");
        Redis::connection()->command('flushdb');
        (new Filesystem)->deleteDirectory((string) config('guardian.storage_path'));
        $this->world = new World;
    }

    protected function tearDown(): void
    {
        DB::purge('root');
        DB::purge('pgsql');
        parent::tearDown();
    }

    protected function asMigrator(\Closure $callback): mixed
    {
        $app = config('database.connections.pgsql');
        config(['database.connections.pgsql' => ['username' => 'guardian_migrator', 'password' => env('GUARDIAN_MIGRATOR_PASSWORD')] + $app]);
        DB::purge('pgsql');
        try {
            return $callback();
        } finally {
            config(['database.connections.pgsql' => $app]);
            DB::purge('pgsql');
        }
    }

    public function call($method, $uri, $parameters = [], $cookies = [], $files = [], $server = [], $content = null)
    {
        // Chaque requête part d'un contexte neuf, comme en production : Laravel garde sinon le contrôleur dans la route.
        $this->app->forgetScopedInstances();
        foreach (Route::getRoutes()->getRoutes() as $route) {
            $route->flushController();
        }
        $response = parent::call($method, $uri, $parameters, $cookies, $files, $server, $content);
        $this->assertMatchesContract($response);

        return $response;
    }

    private function assertMatchesContract(TestResponse $response): void
    {
        $route = request()->route();
        $uri = $route?->uri() ?? '';
        if (! str_starts_with($uri, 'api/v1/')) {
            return;
        }
        $content = (string) $response->getContent();
        $status = $response->getStatusCode();
        if ($content === '') {
            $operation = app(Contracts::class)->operation(request()->method(), $uri);
            self::assertObjectHasProperty((string) $status, $operation->responses, "Statut {$status} absent du contrat : {$uri}");

            return;
        }
        $type = explode(';', (string) $response->headers->get('Content-Type'))[0];
        $errors = app(Contracts::class)->validateResponse(request()->method(), $uri, $status, $type, str_contains($type, 'json') ? json_decode($content) : $content);
        self::assertSame([], $errors, "Réponse non conforme au contrat : {$uri} {$status} {$content}");
        self::assertTrue($response->headers->has('X-Request-ID'));
    }

    /** @param array<string, mixed> $body */
    protected function agentPost(string $token, string $path, array $body = [], int $expected = 200): TestResponse
    {
        $this->app->forgetScopedInstances();

        return $this->postJson("/api/v1/agents/{$path}", $body, ['Authorization' => "Bearer {$token}"])->assertStatus($expected);
    }
}
