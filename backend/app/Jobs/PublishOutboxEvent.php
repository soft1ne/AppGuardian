<?php

declare(strict_types=1);

namespace App\Jobs;

use App\Infrastructure\Persistence\Outbox;
use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;

/** Ne transporte que des identifiants ; l'entité est relue sous contexte tenant. */
final class PublishOutboxEvent implements ShouldQueue
{
    use Dispatchable, Queueable;

    public function __construct(public readonly string $organizationId, public readonly string $eventId) {}

    public function handle(Outbox $outbox): void
    {
        $outbox->publish($this->organizationId, $this->eventId);
    }
}
