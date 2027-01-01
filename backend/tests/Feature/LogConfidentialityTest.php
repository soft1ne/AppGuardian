<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Support\ScrubLogs;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Monolog\Handler\StreamHandler;
use RuntimeException;
use Tests\Support\Report;
use Tests\Support\RunsScans;
use Tests\Support\World;
use Tests\TestCase;
use Throwable;

/** Ce qui part réellement sur la sortie d'erreur du serveur, avec la configuration de production. */
final class LogConfidentialityTest extends TestCase
{
    use RunsScans;

    private const string CANARY = 'SYNTHETICcanary9f3a';

    private string $file;

    protected function setUp(): void
    {
        parent::setUp();
        $this->file = (string) tempnam(sys_get_temp_dir(), 'log');
        config(['logging.default' => 'stderr', 'logging.channels.stderr.handler_with.stream' => $this->file]);
        self::assertSame(StreamHandler::class, config('logging.channels.stderr.handler'));
        self::assertSame(ScrubLogs::class, config('logging.channels.stderr.processors.0'));
        $this->app->forgetInstance('log');
        Log::clearResolvedInstances();
    }

    private function logs(): string
    {
        return (string) file_get_contents($this->file);
    }

    public function test_sql_errors_never_expose_their_values(): void
    {
        foreach ([
            fn () => DB::select('SELECT ?::uuid', [self::CANARY]),
            fn () => DB::insert('INSERT INTO users (id, email, password_hash) VALUES (?, ?, ?)', ['x', 'a@b.example', self::CANARY]),
        ] as $query) {
            try {
                $query();
                self::fail();
            } catch (Throwable $e) {
                self::assertStringContainsString(self::CANARY, $e->getMessage(), 'témoin : sans barrière, la valeur serait journalisée');
                app(ExceptionHandler::class)->report($e);
                app(ExceptionHandler::class)->report(new RuntimeException('enveloppe', 0, $e));
                Log::error('échec', ['exception' => $e, 'details' => ['cause' => $e]]);
            }
        }
        self::assertStringNotContainsString(self::CANARY, $this->logs());
        self::assertStringContainsString('Erreur SQL 22P02', $this->logs());
        self::assertStringContainsString('LogConfidentialityTest.php', $this->logs(), 'l\'emplacement reste exploitable');
    }

    public function test_credentials_in_messages_are_redacted(): void
    {
        app(ExceptionHandler::class)->report(new RuntimeException('clone https://bot:'.self::CANARY.'@gitlab.synthetic.test'));
        Log::warning('refus {detail}', ['detail' => 'Authorization: Bearer '.self::CANARY, 'nested' => ['token='.self::CANARY]]);
        self::assertStringNotContainsString(self::CANARY, $this->logs());
        self::assertStringContainsString('[REDACTED]', $this->logs());
    }

    public function test_ingestion_failure_does_not_log_inventory_content(): void
    {
        $r = $this->repository($this->world->tenant('alpha'));
        World::root()->statement('ALTER TABLE findings ADD CONSTRAINT panne CHECK (false) NOT VALID');
        try {
            $this->scan($r, Report::make()->secret(location: 'src/'.self::CANARY.'.js'));
        } finally {
            World::root()->statement('ALTER TABLE findings DROP CONSTRAINT panne');
        }
        self::assertStringContainsString('outbox_effect_failed', $this->logs());
        self::assertStringNotContainsString(self::CANARY, $this->logs());
    }
}
