<?php

declare(strict_types=1);

namespace App\Infrastructure\Persistence;

use App\Domain\Audit\Audit;
use App\Domain\Inventory\JobEvents;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use App\Jobs\PublishOutboxEvent;
use Illuminate\Contracts\Container\Container;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Throwable;

/**
 * Outbox transactionnelle : distribution au moins une fois par Redis, effet unique en PostgreSQL.
 * published_at n'est posé que dans la transaction de l'effet ; un message Redis perdu est donc réémis.
 */
final class Outbox
{
    public function __construct(
        private readonly TenantContext $context,
        private readonly TenantDirectory $tenants,
        private readonly Audit $audit,
        private readonly Container $container,
    ) {}

    /** Résolu à l'usage : un effet peut lui-même enregistrer un événement. */
    private function effects(): JobEvents
    {
        return $this->container->make(JobEvents::class);
    }

    /** @param array<string, string> $payload identifiants uniquement */
    public function record(string $type, array $payload): void
    {
        DB::insert(
            'INSERT INTO outbox_events (id, organization_id, event_type, payload) VALUES (?, ?, ?, ?::jsonb)',
            [(string) Str::uuid7(), $this->context->id(), $type, json_encode($payload, JSON_THROW_ON_ERROR)],
        );
    }

    public function dispatchDue(): int
    {
        return $this->tenants->each('outbox_dispatch', function (string $organizationId): int {
            $events = $this->context->run($organizationId, fn () => DB::select(
                'UPDATE outbox_events SET attempt_count = attempt_count + 1, available_at = clock_timestamp() + make_interval(secs => ?)
                 WHERE id IN (SELECT id FROM outbox_events WHERE published_at IS NULL AND available_at <= clock_timestamp() ORDER BY available_at LIMIT 200 FOR UPDATE SKIP LOCKED)
                 RETURNING id',
                [(int) config('guardian.outbox.redispatch_after')],
            ));
            foreach ($events as $event) {
                try {
                    PublishOutboxEvent::dispatch($organizationId, $event->id);
                } catch (Throwable $e) {
                    Log::warning('outbox_queue_unavailable', ['exception' => $e::class]);

                    return 0;
                }
            }

            return count($events);
        }, inTransaction: false);
    }

    /** Exécute l'effet au plus une fois. Retourne faux si l'événement est déjà publié, inconnu, en cours ailleurs ou à reprendre. */
    public function publish(string $organizationId, string $eventId): bool
    {
        try {
            return $this->attempt($organizationId, $eventId);
        } catch (Throwable $e) {
            // Le message d'une exception SQL contient les valeurs traitées : seule sa nature est journalisée.
            Log::error('outbox_effect_failed', ['event_id' => $eventId, 'exception' => $e::class, 'code' => (string) $e->getCode(), 'at' => basename($e->getFile()).':'.$e->getLine()]);
            $this->context->run($organizationId, function () use ($eventId): void {
                $event = DB::selectOne('SELECT payload, attempt_count FROM outbox_events WHERE id = ? AND published_at IS NULL FOR UPDATE SKIP LOCKED', [$eventId]);
                if ($event !== null) {
                    $this->effects()->failed(json_decode($event->payload, true, 8, JSON_THROW_ON_ERROR), (int) $event->attempt_count);
                }
            });

            return false;
        }
    }

    private function attempt(string $organizationId, string $eventId): bool
    {
        return $this->context->run($organizationId, function () use ($eventId): bool {
            $event = DB::selectOne('SELECT id, event_type, payload FROM outbox_events WHERE id = ? AND published_at IS NULL FOR UPDATE SKIP LOCKED', [$eventId]);
            if ($event === null) {
                return false;
            }
            /** @var array<string, string> $payload */
            $payload = json_decode($event->payload, true, 8, JSON_THROW_ON_ERROR);
            if (! $this->effects()->apply($event->event_type, $payload)) {
                DB::update('UPDATE outbox_events SET available_at = clock_timestamp() + make_interval(secs => 5) WHERE id = ?', [$eventId]);

                return false;
            }
            $this->audit->system($event->event_type.'.published', 'job', $payload['job_id'] ?? null, $payload);
            DB::update('UPDATE outbox_events SET published_at = clock_timestamp() WHERE id = ?', [$eventId]);

            return true;
        });
    }
}
