<?php

declare(strict_types=1);

namespace App\Console\Commands;

use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

final class MigrateCommand extends Command
{
    protected $signature = 'guardian:migrate';

    protected $description = 'Applique les migrations sous verrou advisory, avec le rôle guardian_migrator';

    private const int LOCK = 7_310_427;

    public function handle(): int
    {
        if (DB::selectOne('SELECT current_user AS name')->name !== 'guardian_migrator') {
            $this->error('Cette commande exige le rôle guardian_migrator.');

            return self::FAILURE;
        }
        if (! DB::selectOne('SELECT pg_try_advisory_lock(?) AS locked', [self::LOCK])->locked) {
            $this->error('Une autre migration est en cours.');

            return self::FAILURE;
        }
        try {
            return $this->call('migrate', ['--force' => true]);
        } finally {
            DB::selectOne('SELECT pg_advisory_unlock(?)', [self::LOCK]);
        }
    }
}
