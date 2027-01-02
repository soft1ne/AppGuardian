<?php

declare(strict_types=1);

namespace App\Providers;

use App\Domain\Entitlements\Entitlements;
use App\Domain\Entitlements\Unrestricted;
use App\Domain\Identity\OrganizationAccess;
use App\Domain\Identity\Permission;
use App\Domain\Jobs\JobTypeRegistry;
use App\Domain\Notifications\MailDispatcher;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use App\Infrastructure\Contracts\Contracts;
use App\Infrastructure\Storage\ArtifactStorage;
use App\Infrastructure\Storage\PrivateFilesystem;
use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ServiceProvider;
use Symfony\Component\Mailer\Transport;
use Symfony\Component\Mime\Email;

final class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->scoped(TenantContext::class);
        $this->app->scoped(OrganizationAccess::class);
        // ADR-044 : une licence signée remplacera cette ligne, sans toucher au métier.
        $this->app->singleton(Entitlements::class, Unrestricted::class);
        $this->app->singleton(Contracts::class, fn () => new Contracts((string) config('guardian.contracts_path')));
        $this->app->singleton(ArtifactStorage::class, fn () => new PrivateFilesystem((string) config('guardian.storage_path')));
        $this->app->singleton(JobTypeRegistry::class, fn () => new JobTypeRegistry((string) $this->app->environment(), (bool) config('guardian.development_job_types')));
        $this->app->bind(MailDispatcher::class, function (): MailDispatcher {
            $dsn = config('guardian.mail.dsn');
            $transport = is_string($dsn) && $dsn !== '' ? Transport::fromDsn($dsn) : null;

            return new MailDispatcher(
                $this->app->make(TenantContext::class), $this->app->make(TenantDirectory::class), $transport === null ? null : function (Email $email) use ($transport): void {
                    $transport->send($email);
                }, (string) config('guardian.mail.from'), rtrim((string) config('app.url'), '/'),
            );
        });
    }

    public function boot(): void
    {
        // Relu à chaque requête : un compte désactivé perd aussi ses sessions ouvertes.
        Auth::provider('active-users', fn ($app, array $config) => (new EloquentUserProvider($app->make('hash'), $config['model']))
            ->withQuery(fn ($query) => $query->where('status', 'active')));
        foreach (Permission::cases() as $permission) {
            Gate::define($permission->value, fn () => app(OrganizationAccess::class)->allows($permission));
        }
        TrustProxies::at((array) config('guardian.trusted_proxies'));
    }
}
