<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Audit\Audit;
use App\Domain\Notifications\MailDispatcher;
use App\Domain\Notifications\Notification;
use App\Domain\Tenancy\TenantContext;
use App\Domain\Watch\WatchStatus;
use App\Http\Present;
use App\Http\PresentMaintenance;
use App\Infrastructure\Persistence\CursorPage;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/** État de la veille, alertes et préférences personnelles de remise. */
final class WatchController
{
    public function __construct(private readonly TenantContext $context, private readonly MailDispatcher $mail) {}

    public function show(WatchStatus $status): JsonResponse
    {
        $state = $status->read();
        $c = $state['catalogue'];

        return new JsonResponse(['data' => [
            'catalogue' => $c === null ? null : ['bundle_id' => $c->bundle_id, 'sequence' => (int) $c->sequence, 'issued_at' => Present::time($c->issued_at), 'expires_at' => Present::time($c->expires_at), 'catalogue_updated_at' => Present::time($c->catalogue_updated_at), 'stale' => $c->stale],
            'pools' => array_map(fn (array $p) => ['knowledge_updated_at' => Present::time($p['knowledge_updated_at'])] + $p, $state['pools']),
            'scan_interval_hours' => (int) config('guardian.watch.scan_interval_hours'), 'email_available' => $this->mail->available(),
        ]]);
    }

    public function notifications(Request $request): JsonResponse
    {
        $query = self::query();
        if (is_string($application = $request->query('application_id'))) {
            $query->where('notification_events.application_id', $application);
        }
        if ($request->query('pending') === 'true') {
            $query->whereNull('notification_events.acknowledged_at')->whereNull('notification_events.closed_at');
        }

        return CursorPage::respond($request, $query, PresentMaintenance::notification(...));
    }

    /** Prendre connaissance d'une alerte ne la ferme pas : seul le problème disparu le fait. */
    public function acknowledge(Request $request, Audit $audit): JsonResponse
    {
        $id = (string) $request->route('notification');
        $event = self::query()->findOrFail($id);
        if (DB::update('UPDATE notification_events SET acknowledged_at = clock_timestamp(), acknowledged_by = ? WHERE id = ? AND acknowledged_at IS NULL', [Auth::id(), $id]) === 1) {
            $audit->user('notifications.acknowledged', 'notification', $id);
            $event = self::query()->findOrFail($id);
        }

        return new JsonResponse(['data' => PresentMaintenance::notification($event)]);
    }

    public function preference(): JsonResponse
    {
        $row = DB::table('notification_channels')->where('user_id', Auth::id())->first();

        return new JsonResponse(['data' => ['email_enabled' => $row->enabled ?? false, 'minimum_severity' => $row->minimum_severity ?? 'high', 'email_available' => $this->mail->available()]]);
    }

    public function setPreference(Request $request): JsonResponse
    {
        $body = $request->attributes->get('contract.body');
        DB::insert(
            'INSERT INTO notification_channels (id, organization_id, user_id, enabled, minimum_severity) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT (organization_id, user_id, type) DO UPDATE SET enabled = EXCLUDED.enabled, minimum_severity = EXCLUDED.minimum_severity, updated_at = clock_timestamp()',
            [(string) Str::uuid7(), $this->context->id(), Auth::id(), $body->email_enabled ? 'true' : 'false', $body->minimum_severity],
        );

        return $this->preference();
    }

    /** @return Builder<Notification> */
    private static function query(): Builder
    {
        return Notification::query()->where('notification_events.announced', true)
            ->leftJoin('applications as a', fn ($j) => $j->on('a.organization_id', 'notification_events.organization_id')->on('a.id', 'notification_events.application_id'))->select('notification_events.*', 'a.name as application_name');
    }
}
