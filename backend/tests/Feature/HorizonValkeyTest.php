<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Infrastructure\Persistence\Outbox;
use Illuminate\Support\Facades\Redis;
use Illuminate\Support\Sleep;
use Laravel\Horizon\Contracts\JobRepository;
use Laravel\Horizon\Contracts\MasterSupervisorRepository;
use Laravel\Horizon\Contracts\MetricsRepository;
use Laravel\Horizon\Jobs\RetryFailedJob;
use Predis\Client;
use Symfony\Component\Process\Process;
use Tests\Support\Jobs\QueueProbe;
use Tests\Support\World;
use Tests\TestCase;

/** ADR-017 : un vrai Horizon sur le serveur Valkey épinglé (scripts Lua, échecs, reprises, métriques, arrêt). */
final class HorizonValkeyTest extends TestCase
{
    private ?Process $horizon = null;

    protected function tearDown(): void
    {
        $this->horizon?->stop(5);
        parent::tearDown();
    }

    public function test_horizon_processes_retries_and_measures_on_valkey(): void
    {
        $server = Redis::connection()->command('info', ['server']);
        self::assertSame('valkey', $server['Server']['server_name'] ?? null);
        self::assertStringStartsWith('9.', (string) $server['Server']['valkey_version']);

        config(['queue.default' => 'redis']);
        $tenant = $this->world->tenant('alpha');
        $this->world->in($tenant->id, fn () => app(Outbox::class)->record('job.succeeded', ['job_id' => $tenant->applicationId]));
        self::assertSame(1, app(Outbox::class)->dispatchDue());
        for ($i = 0; $i < 20; $i++) {
            QueueProbe::dispatch("ok{$i}");
        }
        QueueProbe::dispatch('retarde')->delay(2);
        QueueProbe::dispatch('echec', true);

        $this->horizon = new Process([PHP_BINARY, 'artisan', 'horizon', '--environment=local'], base_path(), ['QUEUE_CONNECTION' => 'redis', 'APP_ENV' => 'testing'], null, 60);
        $this->horizon->start();
        $jobs = app(JobRepository::class);
        $this->until(fn () => count(array_filter($this->seen(), fn ($l) => str_starts_with($l, 'ok') || str_starts_with($l, 'retarde'))) === 21, 'missions traitées');
        $this->until(fn () => $jobs->countFailed() === 1, 'échec enregistré');
        self::assertCount(3, array_filter($this->seen(), fn ($l) => str_starts_with($l, 'echec')), 'trois essais');
        $this->until(fn () => $jobs->countCompleted() === 22, 'missions terminées');
        self::assertSame(1, (int) World::root()->selectOne('SELECT count(*) AS n FROM outbox_events WHERE published_at IS NOT NULL')->n);
        foreach ($this->seen() as $line) {
            self::assertSame('', explode('|', $line)[2], 'contexte tenant résiduel dans un worker');
        }

        // Relance manuelle d'un échec, métriques et supervision : les autres scripts Lua d'Horizon.
        (new RetryFailedJob($jobs->getFailed()->first()->id))->handle(app('queue'), $jobs);
        $this->until(fn () => $jobs->countFailed() === 2, 'relance traitée');
        $metrics = app(MetricsRepository::class);
        self::assertContains(QueueProbe::class, $metrics->measuredJobs());
        $metrics->snapshot();
        self::assertNotEmpty($metrics->snapshotsForJob(QueueProbe::class));
        self::assertCount(1, app(MasterSupervisorRepository::class)->all());

        // Toutes les clés portent le préfixe de l'installation : un Valkey partagé ne mélange rien.
        $keys = (new Client(['host' => config('database.redis.default.host'), 'port' => config('database.redis.default.port'), 'password' => config('database.redis.default.password')]))->keys('*');
        self::assertNotEmpty($keys);
        self::assertSame([], array_values(array_filter($keys, fn ($k) => ! str_starts_with($k, 'ag:test:'))));

        $this->horizon->signal(SIGTERM);
        $this->until(fn () => ! $this->horizon->isRunning(), 'arrêt propre');
        self::assertSame(0, $this->horizon->getExitCode());
    }

    /** @return list<string> */
    private function seen(): array
    {
        return Redis::connection()->command('lrange', ['probe', 0, -1]);
    }

    private function until(\Closure $condition, string $label): void
    {
        for ($end = microtime(true) + 20; microtime(true) < $end; Sleep::for(100)->milliseconds()) {
            if ($condition()) {
                return;
            }
        }
        self::fail("{$label} : délai dépassé\n".$this->horizon?->getOutput().$this->horizon?->getErrorOutput());
    }
}
