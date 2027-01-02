<?php

declare(strict_types=1);

namespace Tests\Support\Jobs;

use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Foundation\Queue\Queueable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Redis;
use RuntimeException;

/** Sonde SYNTHETIC exécutée par un vrai Horizon : trace son passage et l'état du contexte tenant. */
final class QueueProbe implements ShouldQueue
{
    use Dispatchable, Queueable;

    public function __construct(public readonly string $name, public readonly bool $fail = false) {}

    public function handle(): void
    {
        $tenant = DB::selectOne("SELECT current_setting('app.tenant_id', true) AS t")->t;
        Redis::connection()->command('rpush', ['probe', [$this->name.'|'.getmypid().'|'.$tenant]]);
        if ($this->fail) {
            throw new RuntimeException('SYNTHETIC');
        }
    }
}
