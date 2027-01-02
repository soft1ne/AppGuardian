<?php

use App\Domain\Jobs\ArtifactIntake;
use App\Domain\Jobs\LeaseSweeper;
use App\Domain\Maintenance\Refresh;
use App\Domain\Notifications\MailDispatcher;
use App\Domain\Remediation\Followup;
use App\Domain\Tenancy\TenantDirectory;
use App\Domain\Watch\Watcher;
use App\Infrastructure\Persistence\Outbox;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schedule;

// Aucun withoutOverlapping/onOneServer : les verrous PostgreSQL garantissent la correction,
// même avec deux schedulers ou sans Redis (dossier 15.1).
Schedule::call(function (): void {
    app(LeaseSweeper::class)->sweep();
    touch(sys_get_temp_dir().'/guardian-last-sweep'); // témoin lu par guardian-scheduler-health
})->name('GuardianSweepLeases')->everyTenSeconds();
Schedule::call(fn () => app(LeaseSweeper::class)->promoteRetries())->name('GuardianPromoteRetries')->everyTenSeconds();
Schedule::call(fn () => app(Outbox::class)->dispatchDue())->name('GuardianOutboxDispatch')->everyFiveSeconds();
Schedule::call(fn () => app(Refresh::class)->due())->name('GuardianRefreshMaintenance')->everyTenSeconds();
Schedule::call(fn () => app(Watcher::class)->run())->name('GuardianWatch')->everyMinute();
Schedule::call(fn () => app(Followup::class)->run())->name('GuardianRemediationFollowup')->everyMinute();
Schedule::call(fn () => app(MailDispatcher::class)->run())->name('GuardianMail')->everyMinute();
Schedule::call(fn () => app(ArtifactIntake::class)->purge())->name('GuardianPurgeStaging')->everyFiveMinutes();
Schedule::call(fn () => app(ArtifactIntake::class)->sweepOrphans())->name('GuardianSweepOrphans')->dailyAt('03:20');
Schedule::call(fn () => app(TenantDirectory::class)->each('purge_idempotency', fn () => DB::table('idempotency_records')->where('expires_at', '<=', now())->delete()))
    ->name('GuardianPurgeIdempotency')->hourly();
