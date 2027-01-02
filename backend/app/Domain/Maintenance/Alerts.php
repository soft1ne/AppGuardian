<?php

declare(strict_types=1);

namespace App\Domain\Maintenance;

use App\Domain\Tenancy\TenantContext;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Une alerte par application et par sujet, où que le problème se trouve. L'unicité est un index de la base, pas une vérification.
 * Une alerte ne se rouvre que si le problème a réellement disparu, puis est revenu.
 *
 * @phpstan-type Topic array{key: string, kind: string, severity: string, subject: string, data: array<string, mixed>}
 */
final class Alerts
{
    /** Au-delà, une seule synthèse : une première analyse ne doit pas produire cent messages. */
    private const int SUMMARY_ABOVE = 5;

    public function __construct(private readonly TenantContext $context) {}

    public function sync(string $applicationId): void
    {
        $name = DB::table('applications')->where('id', $applicationId)->value('name');
        $baseline = DB::table('application_watch')->where('application_id', $applicationId)->value('baseline_at');
        $vulnerabilities = $this->vulnerabilities($applicationId);
        $fresh = $this->missing($vulnerabilities);
        $grouped = $fresh !== [] && ($baseline === null || count($fresh) > self::SUMMARY_ABOVE);
        $this->insert($applicationId, $fresh, ! $grouped);
        if ($grouped) {
            $count = array_count_values(array_column($fresh, 'severity'));
            $worst = array_find(['critical', 'high', 'unknown', 'medium', 'low'], fn (string $s) => isset($count[$s])) ?? 'unknown';
            $this->insert($applicationId, [['key' => "summary:{$applicationId}:".Str::uuid7(), 'kind' => 'vulnerability_summary', 'severity' => $worst, 'subject' => $name, 'data' => ['count' => count($fresh), 'severities' => $count, 'first' => $baseline === null]]], true);
        }
        $others = [...$this->support($applicationId), ...$this->watch($applicationId, $name)];
        $this->insert($applicationId, $this->missing($others), true);
        $this->close($applicationId, [...$vulnerabilities, ...$others]);
        // La synthèse initiale n'est due qu'une fois ; une application jamais évaluée l'attend encore.
        if ($baseline === null && DB::selectOne("SELECT 1 FROM scans WHERE application_id = ? AND status = 'ingested' UNION ALL SELECT 1 FROM evidence_imports WHERE application_id = ? AND status = 'accepted' LIMIT 1", [$applicationId, $applicationId]) !== null) {
            DB::update('UPDATE application_watch SET baseline_at = clock_timestamp() WHERE application_id = ?', [$applicationId]);
        }
    }

    /** @return list<Topic> */
    private function vulnerabilities(string $applicationId): array
    {
        $topics = [];
        foreach (DB::select(
            "SELECT f.rule_id AS advisory, v.title, f.severity, c.name AS package, f.fixed_versions, 'code' AS place, false AS production FROM findings f
                JOIN resources r ON r.organization_id = f.organization_id AND r.id = f.resource_id JOIN components c ON c.organization_id = f.organization_id AND c.id = f.component_id JOIN vulnerabilities v ON v.organization_id = f.organization_id AND v.id = f.vulnerability_id
                WHERE f.application_id = ? AND f.status = 'open' AND f.class = 'cve' AND f.source_ref = r.default_ref
             UNION ALL
             SELECT v.advisory_id, v.title, e.severity, e.package, e.fixed_versions, n.slug, n.kind = 'prod' FROM exposures e
                JOIN vulnerabilities v ON v.organization_id = e.organization_id AND v.id = e.vulnerability_id JOIN environments n ON n.organization_id = e.organization_id AND n.id = e.environment_id
                WHERE e.application_id = ? AND e.status = 'open' ORDER BY 1, 4", [$applicationId, $applicationId]) as $r) {
            $key = "vulnerability:{$applicationId}:{$r->advisory}";
            $t = $topics[$key] ?? ['key' => $key, 'kind' => 'vulnerability', 'severity' => $r->severity, 'subject' => $r->advisory, 'data' => ['title' => $r->title, 'packages' => [], 'places' => [], 'production' => false, 'fixable' => false]];
            if (Planner::SEVERITY[$r->severity] > Planner::SEVERITY[$t['severity']]) {
                $t['severity'] = $r->severity;
            }
            if (count($t['data']['packages']) < 10 && ! in_array($r->package, $t['data']['packages'], true)) {
                $t['data']['packages'][] = mb_substr($r->package, 0, 200);
            }
            if (count($t['data']['places']) < 20 && ! in_array($r->place, $t['data']['places'], true)) {
                $t['data']['places'][] = $r->place;
            }
            $t['data']['production'] = $t['data']['production'] || $r->production;
            $t['data']['fixable'] = $t['data']['fixable'] || $r->fixed_versions !== '[]';
            $topics[$key] = $t;
        }

        return array_values($topics);
    }

    /** @return list<Topic> */
    private function support(string $applicationId): array
    {
        return array_map(fn (object $s) => [
            'key' => "support:{$applicationId}:{$s->product}:{$s->version}:{$s->state}", 'kind' => "support_{$s->state}", 'severity' => $s->state === 'ended' ? 'high' : 'medium',
            'subject' => mb_substr("{$s->label} {$s->version}", 0, 300), 'data' => ['eol_at' => $s->eol_at, 'estimated' => $s->estimated, 'places' => array_slice(array_column(json_decode($s->places, true), 'name'), 0, 20)],
        ], DB::select("SELECT product, label, version, state, eol_at, estimated, places FROM support_statuses WHERE application_id = ? AND (state = 'ended' OR (state = 'ending' AND eol_at <= clock_timestamp()::date + 180))", [$applicationId]));
    }

    /** @return list<Topic> une veille arrêtée est elle-même une alerte */
    private function watch(string $applicationId, string $name): array
    {
        $action = DB::selectOne("SELECT rules FROM maintenance_actions WHERE application_id = ? AND status = 'open' AND kind = 'restore_watch'", [$applicationId]);

        return $action === null ? [] : [['key' => "watch:{$applicationId}", 'kind' => 'watch', 'severity' => 'high', 'subject' => $name, 'data' => ['reasons' => json_decode($action->rules, true)]]];
    }

    /**
     * @param  list<Topic>  $topics
     * @return list<Topic> sans alerte ouverte
     */
    private function missing(array $topics): array
    {
        $open = array_flip(array_column(DB::select('SELECT dedup_key FROM notification_events WHERE closed_at IS NULL AND dedup_key = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)))', [json_encode(array_column($topics, 'key'), JSON_THROW_ON_ERROR)]), 'dedup_key'));

        return array_values(array_filter($topics, fn (array $t) => ! isset($open[$t['key']])));
    }

    /** @param list<Topic> $topics */
    private function insert(string $applicationId, array $topics, bool $announced): void
    {
        foreach (array_chunk($topics, 500) as $batch) {
            $json = json_encode(array_map(fn (array $t) => ['id' => (string) Str::uuid7(), 'data' => (object) $t['data']] + $t, $batch), JSON_THROW_ON_ERROR);
            $created = DB::select(
                'INSERT INTO notification_events (id, organization_id, application_id, kind, dedup_key, severity, subject, data, announced)
                 SELECT x.id, ?, ?, x.kind, x.key, x.severity, x.subject, x.data, ? FROM jsonb_to_recordset(?::jsonb) AS x(id uuid, kind text, key text, severity text, subject text, data jsonb)
                 ON CONFLICT (organization_id, dedup_key) WHERE closed_at IS NULL DO NOTHING RETURNING id',
                [$this->context->id(), $applicationId, $announced ? 'true' : 'false', $json],
            );
            if ($announced && $created !== []) {
                // « unknown » est traité comme « high » : une gravité inconnue n'est pas une gravité faible.
                DB::insert(
                    "INSERT INTO notification_deliveries (organization_id, event_id, channel_id)
                     SELECT e.organization_id, e.id, c.id FROM notification_events e JOIN notification_channels c ON c.organization_id = e.organization_id AND c.enabled
                     WHERE e.id = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)::uuid))
                       AND array_position(ARRAY['low', 'medium', 'high', 'critical'], CASE e.severity WHEN 'unknown' THEN 'high' ELSE e.severity END) >= array_position(ARRAY['low', 'medium', 'high', 'critical'], c.minimum_severity)
                     ON CONFLICT DO NOTHING",
                    [json_encode(array_column($created, 'id'), JSON_THROW_ON_ERROR)],
                );
            }
        }
    }

    /** @param list<Topic> $topics sujets encore vrais */
    private function close(string $applicationId, array $topics): void
    {
        DB::update(
            "UPDATE notification_events SET closed_at = clock_timestamp() WHERE application_id = ? AND closed_at IS NULL AND kind <> 'vulnerability_summary' AND dedup_key NOT IN (SELECT jsonb_array_elements_text(?::jsonb))",
            [$applicationId, json_encode(array_column($topics, 'key'), JSON_THROW_ON_ERROR)],
        );
    }
}
