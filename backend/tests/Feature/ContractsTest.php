<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Infrastructure\Contracts\Contracts;
use Illuminate\Support\Facades\Route;
use Tests\TestCase;

final class ContractsTest extends TestCase
{
    public function test_shared_schema_fixtures(): void
    {
        $fixtures = json_decode((string) file_get_contents(config('guardian.contracts_path').'/fixtures/schema-cases.json'));
        self::assertGreaterThan(10, count($fixtures->cases));
        foreach ($fixtures->cases as $case) {
            self::assertSame($case->valid, app(Contracts::class)->validateSchema($case->schema, $case->document) === [], "{$case->schema} — {$case->name}");
        }
    }

    public function test_routes_and_openapi_describe_the_same_api(): void
    {
        $openapi = json_decode((string) file_get_contents(config('guardian.contracts_path').'/dist/openapi.json'), true);
        $contract = [];
        foreach ($openapi['paths'] as $path => $operations) {
            foreach (array_intersect(array_keys($operations), ['get', 'post', 'put', 'patch', 'delete']) as $method) {
                $contract[] = strtoupper($method).' '.$path;
            }
        }
        $routes = [];
        foreach (Route::getRoutes() as $route) {
            if (str_starts_with($route->uri(), 'api/v1/')) {
                $routes[] = $route->methods()[0].' /'.substr($route->uri(), 7);
            } else {
                self::assertContains($route->uri(), ['health/live', 'health/ready'], 'Route inattendue exposée');
            }
        }
        self::assertEqualsCanonicalizing($contract, $routes);
    }

    public function test_every_organization_route_enforces_membership_and_a_permission(): void
    {
        $checked = 0;
        foreach (Route::getRoutes() as $route) {
            if (str_contains($route->uri(), '{org}')) {
                $middleware = implode(' ', $route->gatherMiddleware());
                self::assertStringContainsString('EnterOrganization', $middleware);
                self::assertMatchesRegularExpression('/can:[a-z]+\.[a-z]+/', $middleware);
                self::assertStringContainsString('auth:web', $middleware);
                $checked++;
            }
        }
        self::assertGreaterThan(15, $checked);
    }
}
