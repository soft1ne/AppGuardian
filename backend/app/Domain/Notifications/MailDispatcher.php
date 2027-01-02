<?php

declare(strict_types=1);

namespace App\Domain\Notifications;

use App\Domain\Tenancy\TenantContext;
use App\Domain\Tenancy\TenantDirectory;
use Closure;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Symfony\Component\Mime\Address;
use Symfony\Component\Mime\Email;
use Throwable;

/**
 * Remise par e-mail, au moins une fois. Un arrêt entre l'envoi et son enregistrement répète le message avec le même Message-ID.
 * Seule l'adresse du compte d'un membre actif peut recevoir : aucune adresse libre, donc aucune fuite vers un tiers.
 */
final class MailDispatcher
{
    private const int MAX_ATTEMPTS = 8;

    /** @param ?Closure(Email): void $send null quand l'installation n'a pas de serveur d'envoi */
    public function __construct(private readonly TenantContext $context, private readonly TenantDirectory $tenants, private readonly ?Closure $send, private readonly string $from, private readonly string $url) {}

    public function available(): bool
    {
        return $this->send !== null;
    }

    public function run(): int
    {
        return $this->send === null ? 0 : $this->tenants->each('mail', function (string $organizationId): int {
            for ($sent = 0; $sent < 50; $sent++) {
                // Une transaction par message : jamais deux envoyeurs pour le même, et un échec n'annule que lui.
                if (! $this->context->run($organizationId, $this->next(...))) {
                    break;
                }
            }

            return $sent;
        }, inTransaction: false);
    }

    private function next(): bool
    {
        $row = DB::selectOne(
            "SELECT d.event_id, d.channel_id, d.attempts, e.kind, e.severity, e.subject, e.data, e.application_id, a.name AS application, u.email, u.status AS user_status, o.status AS organization_status, e.organization_id
             FROM notification_deliveries d JOIN notification_events e ON e.organization_id = d.organization_id AND e.id = d.event_id JOIN organizations o ON o.id = d.organization_id
             JOIN notification_channels c ON c.organization_id = d.organization_id AND c.id = d.channel_id JOIN users u ON u.id = c.user_id LEFT JOIN applications a ON a.organization_id = e.organization_id AND a.id = e.application_id
             WHERE d.status = 'pending' AND d.available_at <= clock_timestamp() AND c.enabled ORDER BY d.available_at, d.event_id LIMIT 1 FOR UPDATE OF d SKIP LOCKED");
        if ($row === null) {
            return false;
        }
        $key = [$row->event_id, $row->channel_id];
        if ($row->user_status !== 'active' || $row->organization_status !== 'active') {
            DB::update("UPDATE notification_deliveries SET status = 'failed' WHERE event_id = ? AND channel_id = ?", $key);

            return true;
        }
        try {
            ($this->send)($this->message($row));
            DB::update("UPDATE notification_deliveries SET status = 'sent', attempts = attempts + 1, sent_at = clock_timestamp() WHERE event_id = ? AND channel_id = ?", $key);
        } catch (Throwable $e) {
            // Le message d'erreur du serveur d'envoi peut contenir l'adresse : seule sa classe est journalisée.
            Log::warning('mail_failed', ['event_id' => $row->event_id, 'exception' => $e::class]);
            DB::update("UPDATE notification_deliveries SET attempts = attempts + 1, status = CASE WHEN attempts + 1 >= ? THEN 'failed' ELSE 'pending' END, available_at = clock_timestamp() + make_interval(secs => 60 * power(2, attempts)::int) WHERE event_id = ? AND channel_id = ?", [self::MAX_ATTEMPTS, ...$key]);
        }

        return true;
    }

    private function message(object $row): Email
    {
        $clean = fn (?string $v): string => trim((string) preg_replace('/[\x00-\x1F\x7F]+/u', ' ', (string) $v));
        $application = $clean($row->application);
        $subject = $clean($row->subject);
        $data = json_decode($row->data, true);
        $title = match ($row->kind) {
            'vulnerability' => "{$application} : faille {$subject}",
            'vulnerability_summary' => "{$application} : {$data['count']} faille(s) connue(s)",
            'support_ending' => "{$application} : {$subject} ne sera bientôt plus maintenu",
            'support_ended' => "{$application} : {$subject} n'est plus maintenu",
            default => "{$application} : la surveillance ne fonctionne plus",
        };
        $level = ['critical' => 'critique', 'high' => 'élevée', 'medium' => 'moyenne', 'low' => 'faible', 'unknown' => 'inconnue'][$row->severity];
        $lines = [$title.'.', "Gravité : {$level}."];
        if ($row->kind === 'vulnerability') {
            $lines[] = $data['production'] ? 'La version en production est concernée.' : 'Aucune version de production connue n\'est concernée ; cela ne prouve pas qu\'elle ne l\'est pas.';
            $lines[] = $data['fixable'] ? 'Une version corrigée existe.' : 'Aucune version corrigée n\'est connue à ce jour.';
        } elseif (isset($data['eol_at'])) {
            $lines[] = "Fin de support : {$data['eol_at']}".($data['estimated'] ? ' (date estimée).' : '.');
        }
        $lines[] = '';
        $lines[] = "Plan de maintenance : {$this->url}/o/{$row->organization_id}/applications/{$row->application_id}";
        $email = (new Email)->from(Address::create($this->from))->to(new Address($row->email))->subject(mb_substr("[AppGuardian] {$title}", 0, 200))->text(implode("\n", $lines)."\n");
        $email->getHeaders()->addIdHeader('Message-ID', "{$row->event_id}.{$row->channel_id}@appguardian");

        return $email;
    }
}
