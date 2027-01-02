<?php

declare(strict_types=1);

namespace App\Providers;

use Laravel\Horizon\HorizonServiceProvider as BaseProvider;

/** Horizon sans tableau de bord : aucune route web n'est enregistrée. */
final class HorizonServiceProvider extends BaseProvider
{
    protected function registerRoutes(): void {}
}
