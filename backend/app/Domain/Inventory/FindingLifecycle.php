<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use App\Domain\Tenancy\TenantContext;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Cycle de vie des constats (dossier 9.4). Une analyse est un intervalle [début, fin] à l'heure du serveur. Elle n'est « plus récente »
 * qu'une autre que si elle commence après la fin de celle-ci ; deux analyses qui se chevauchent ne se départagent pas, et le doute
 * profite toujours au risque : une présence rouvre, une absence ne résout pas.
 *
 * Les tables grossissent pendant la transaction, à l'insu des statistiques : sans précaution, le planificateur compare chaque lot à tout
 * ce qui précède et la durée devient quadratique. « LATERAL … OFFSET 0 » impose une recherche par clé pour chaque ligne.
 * Sous RLS, un transtypage n'est pas « leakproof » et interdit l'index : les identifiants sont donc typés dès la lecture du JSON.
 *
 * @phpstan-import-type FindingLine from InventoryReader
 */
final class FindingLifecycle
{
    private const array SCANNERS = ['cve' => 'trivy', 'secret' => 'gitleaks'];

    /**
     * Écosystèmes dont l'agent sait reconnaître les fichiers. Leur disparition du dépôt est donc un fait constaté ;
     * pour tout autre, l'absence du rapport ne prouve rien.
     */
    private const array RECOGNISED = ['npm', 'composer', 'pypi', 'golang', 'gem', 'cargo', 'nuget'];

    /** Une exécution r peut prouver l'absence du constat f : même conditions de preuve, au moins aussi bonnes. */
    private const string REASON = <<<'SQL'
        CASE
            WHEN r.status IN ('error', 'unsupported') THEN 'scanner_error'
            WHEN r.status <> 'complete' THEN 'coverage_partial'
            WHEN f.class = 'cve' AND NOT (c.ecosystem = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb))) OR jsonb_exists(r.coverage -> 'ecosystems', c.ecosystem)) THEN 'ecosystem_not_covered'
            WHEN r.scanner_version <> f.present_scanner_version AND NOT (
                r.scanner_version ~ '^\d{1,6}(\.\d{1,6}){0,3}$' AND f.present_scanner_version ~ '^\d{1,6}(\.\d{1,6}){0,3}$'
                AND string_to_array(r.scanner_version, '.')::int[] >= string_to_array(f.present_scanner_version, '.')::int[]) THEN 'scanner_older'
            WHEN f.class = 'cve' AND (r.knowledge_at IS NULL OR r.knowledge_at < f.present_knowledge_at) THEN 'knowledge_older'
            WHEN r.started_at < f.present_until THEN 'order_ambiguous'
        END
        SQL;

    public function __construct(private readonly TenantContext $context) {}

    /**
     * @param  list<FindingLine>  $lines
     * @return int nouveaux constats
     */
    public function present(ScanEvidence $scan, array $lines): int
    {
        $organizationId = $this->context->id();
        $rows = [];
        foreach ($lines as $line) {
            $advisory = self::advisory($line['rule_id'], $line['aliases']);
            $identity = $line['component'] === null ? null : ComponentIdentity::hash('library', $line['component']);
            $key = $line['class'] === 'cve' ? [$advisory, $identity, $line['location']] : [$line['rule_id'], $line['location'], $line['line']];
            $fingerprint = hash('sha256', json_encode(['source', $line['class'], ...$key], JSON_THROW_ON_ERROR));
            $rows[$fingerprint] = [
                'id' => (string) Str::uuid7(), 'observation_id' => (string) Str::uuid7(), 'fingerprint' => $fingerprint, 'run_id' => $scan->runs[self::SCANNERS[$line['class']]],
                'rule_id' => $advisory, 'identity_hash' => $identity,
                'aliases' => array_values(array_unique(array_diff([$line['rule_id'], ...$line['aliases']], [$advisory]))),
            ] + $line;
        }
        $this->catalogue($organizationId, $rows);
        $json = json_encode(array_map(fn (array $r) => array_diff_key($r, ['component' => 0, 'kind' => 0]), array_values($rows)), JSON_THROW_ON_ERROR);

        // L'identifiant du constat, nouveau ou existant, vient de l'index d'unicité lui-même : aucune seconde recherche à planifier.
        $known = array_column(DB::select(
            "INSERT INTO findings (id, organization_id, application_id, resource_id, source_scope, source_ref, class, fingerprint, rule_id, vulnerability_id, component_id, location, line, severity, fixed_versions,
                first_seen_at, last_seen_at, present_until, present_scanner_version, present_knowledge_at, latest_started_at, latest_knowledge_at)
             SELECT x.id, r.organization_id, ?, ?, 'source', ?, x.class, x.fingerprint, x.rule_id, v.id, c.id, x.location, x.line, x.severity, x.fixed_versions,
                r.started_at, r.started_at, r.completed_at, r.scanner_version, r.knowledge_at, r.started_at, r.knowledge_at
             FROM jsonb_to_recordset(?::jsonb) AS x(id uuid, fingerprint text, run_id uuid, rule_id text, identity_hash text, class text, location text, line int, severity text, fixed_versions jsonb)
             JOIN scan_runs r ON r.organization_id = ? AND r.id = x.run_id
             LEFT JOIN LATERAL (SELECT id FROM vulnerabilities WHERE x.class = 'cve' AND organization_id = r.organization_id AND advisory_id = x.rule_id OFFSET 0) v ON true
             LEFT JOIN LATERAL (SELECT id FROM components WHERE organization_id = r.organization_id AND identity_hash = x.identity_hash OFFSET 0) c ON true
             ON CONFLICT (organization_id, application_id, resource_id, source_ref, fingerprint) DO UPDATE SET updated_at = clock_timestamp() RETURNING id, fingerprint",
            [$scan->applicationId, $scan->resourceId, $scan->ref, $json, $organizationId],
        ), 'id', 'fingerprint');
        $created = [];
        $observations = [];
        foreach ($rows as $fingerprint => $row) {
            $observations[] = ['observation_id' => $row['observation_id'], 'finding_id' => $known[$fingerprint], 'run_id' => $row['run_id'], 'severity' => $row['severity'], 'fixed_versions' => $row['fixed_versions']];
            if ($known[$fingerprint] === $row['id']) {
                $created[] = $row['id'];
            }
        }
        $json = json_encode($observations, JSON_THROW_ON_ERROR);

        // Une observation par constat et par exécution ; les lots suivants et les rejeux n'en ajoutent pas.
        DB::insert(
            "INSERT INTO finding_observations (id, organization_id, finding_id, scan_run_id, snapshot_id, state, severity, fixed_versions, observed_at)
             SELECT x.observation_id, r.organization_id, x.finding_id, r.id, r.snapshot_id, 'present', x.severity, x.fixed_versions, r.started_at
             FROM jsonb_to_recordset(?::jsonb) AS x(observation_id uuid, finding_id uuid, run_id uuid, severity text, fixed_versions jsonb)
             JOIN scan_runs r ON r.organization_id = ? AND r.id = x.run_id
             ON CONFLICT (organization_id, finding_id, scan_run_id) DO NOTHING",
            [$json, $organizationId],
        );
        // « newer » est faux seulement si cette analyse s'est terminée avant le début de la dernière prise en compte.
        DB::update(
            "UPDATE findings f SET
                first_seen_at = LEAST(f.first_seen_at, o.started_at), last_seen_at = GREATEST(f.last_seen_at, o.started_at), present_until = GREATEST(f.present_until, o.completed_at),
                present_scanner_version = CASE WHEN o.newer THEN o.scanner_version ELSE f.present_scanner_version END,
                present_knowledge_at = GREATEST(f.present_knowledge_at, o.knowledge_at),
                severity = CASE WHEN o.newer THEN o.severity ELSE f.severity END, fixed_versions = CASE WHEN o.newer THEN o.fixed_versions ELSE f.fixed_versions END,
                status = CASE WHEN o.newer THEN 'open' ELSE f.status END, resolved_at = CASE WHEN o.newer THEN NULL ELSE f.resolved_at END,
                latest_observation_id = CASE WHEN o.newer THEN o.id ELSE f.latest_observation_id END, latest_state = CASE WHEN o.newer THEN 'present' ELSE f.latest_state END,
                latest_reason = CASE WHEN o.newer THEN NULL ELSE f.latest_reason END, latest_started_at = GREATEST(f.latest_started_at, o.started_at),
                latest_knowledge_at = CASE WHEN o.newer THEN o.knowledge_at ELSE f.latest_knowledge_at END, updated_at = clock_timestamp()
             FROM (SELECT o.id, o.finding_id, o.severity, o.fixed_versions, r.started_at, r.completed_at, r.scanner_version, r.knowledge_at, r.completed_at > g.latest_started_at AS newer
                   FROM jsonb_to_recordset(?::jsonb) AS x(observation_id uuid)
                   CROSS JOIN LATERAL (SELECT * FROM finding_observations WHERE organization_id = ? AND id = x.observation_id OFFSET 0) o
                   JOIN scan_runs r ON r.organization_id = o.organization_id AND r.id = o.scan_run_id
                   CROSS JOIN LATERAL (SELECT latest_started_at FROM findings WHERE organization_id = o.organization_id AND id = o.finding_id OFFSET 0) g) o
             WHERE f.organization_id = ? AND f.id = o.finding_id",
            [$json, $organizationId, $organizationId],
        );
        $this->alreadyResolved($scan, $created);

        return count($created);
    }

    /**
     * Constats ouverts que cette analyse n'a pas revus : résolus si elle prouve leur absence, inconnus sinon.
     *
     * @return array{resolved: int, unknown: int}
     */
    public function absent(ScanEvidence $scan): array
    {
        $counts = ['resolved' => 0, 'unknown' => 0];
        $organizationId = $this->context->id();
        foreach (self::SCANNERS as $class => $scanner) {
            DB::insert(
                "INSERT INTO finding_observations (id, organization_id, finding_id, scan_run_id, snapshot_id, state, reason, severity, fixed_versions, observed_at)
                 SELECT gen_random_uuid(), m.organization_id, m.finding_id, m.run_id, m.snapshot_id, CASE WHEN m.reason IS NULL THEN 'absent' ELSE 'unknown' END, m.reason, m.severity, m.fixed_versions, m.started_at
                 FROM (SELECT f.organization_id, f.id AS finding_id, r.id AS run_id, f.severity, f.fixed_versions, r.started_at, r.snapshot_id, ".self::REASON." AS reason
                    FROM findings f JOIN scan_runs r ON r.organization_id = f.organization_id AND r.id = ?
                    LEFT JOIN LATERAL (SELECT ecosystem FROM components WHERE organization_id = f.organization_id AND id = f.component_id OFFSET 0) c ON true
                    LEFT JOIN LATERAL (SELECT true AS yes FROM finding_observations WHERE organization_id = f.organization_id AND finding_id = f.id AND scan_run_id = r.id OFFSET 0) seen ON true
                    WHERE f.organization_id = ? AND f.application_id = ? AND f.resource_id = ? AND f.source_ref = ? AND f.class = ? AND f.status = 'open' AND seen.yes IS NULL
                      AND r.completed_at > f.latest_started_at -- une analyse plus ancienne n'apprend rien sur l'état actuel
                 ) m",
                [json_encode(self::RECOGNISED, JSON_THROW_ON_ERROR), $scan->runs[$scanner], $organizationId, $scan->applicationId, $scan->resourceId, $scan->ref, $class],
            );
            foreach ($this->conclude($scan->runs[$scanner]) as $row) {
                $counts[$row->status === 'resolved' ? 'resolved' : 'unknown']++;
            }
        }

        return $counts;
    }

    /**
     * Une analyse reçue en retard peut révéler un constat qu'une analyse postérieure, déjà enregistrée, ne contenait plus.
     *
     * @param  list<string>  $created
     */
    private function alreadyResolved(ScanEvidence $scan, array $created): void
    {
        if ($created === []) {
            return;
        }
        DB::insert(
            "INSERT INTO finding_observations (id, organization_id, finding_id, scan_run_id, snapshot_id, state, severity, fixed_versions, observed_at)
             SELECT gen_random_uuid(), l.organization_id, l.finding_id, l.run_id, l.snapshot_id, 'absent', l.severity, l.fixed_versions, l.started_at
             FROM (SELECT DISTINCT ON (f.id) f.organization_id, f.id AS finding_id, r.id AS run_id, r.snapshot_id, r.started_at, f.severity, f.fixed_versions
                FROM jsonb_to_recordset(?::jsonb) AS x(id uuid) CROSS JOIN LATERAL (SELECT * FROM findings WHERE organization_id = ? AND id = x.id OFFSET 0) f
                JOIN scans s ON s.organization_id = f.organization_id AND s.application_id = f.application_id AND s.resource_id = f.resource_id AND s.requested_ref = f.source_ref AND s.status = 'ingested' AND s.id <> ?
                JOIN scan_runs r ON r.organization_id = s.organization_id AND r.scan_id = s.id AND r.scanner = CASE f.class WHEN 'cve' THEN 'trivy' ELSE 'gitleaks' END
                LEFT JOIN LATERAL (SELECT ecosystem FROM components WHERE organization_id = f.organization_id AND id = f.component_id OFFSET 0) c ON true
                WHERE r.started_at >= f.present_until AND (".self::REASON.') IS NULL
                ORDER BY f.id, r.started_at DESC, r.id DESC) l',
            [json_encode(array_map(fn (string $id) => ['id' => $id], $created), JSON_THROW_ON_ERROR), $this->context->id(), $scan->scanId, json_encode(self::RECOGNISED, JSON_THROW_ON_ERROR)],
        );
        $this->conclude(null, $created);
    }

    /**
     * Reporte sur les constats la conclusion d'une exécution qui ne les a pas vus.
     *
     * @param  list<string>|null  $findings  restreint à ces constats, quelle que soit l'exécution
     * @return array<object{status: string}>
     */
    private function conclude(?string $runId, ?array $findings = null): array
    {
        return DB::select(
            "UPDATE findings f SET status = CASE WHEN o.state = 'absent' THEN 'resolved' ELSE f.status END, resolved_at = CASE WHEN o.state = 'absent' THEN o.observed_at END,
                latest_observation_id = o.id, latest_state = o.state, latest_reason = o.reason, latest_started_at = GREATEST(f.latest_started_at, o.observed_at), latest_knowledge_at = r.knowledge_at, updated_at = clock_timestamp()
             FROM finding_observations o JOIN scan_runs r ON r.organization_id = o.organization_id AND r.id = o.scan_run_id
             WHERE o.organization_id = ? AND o.state <> 'present' AND f.organization_id = o.organization_id AND f.id = o.finding_id AND ".($runId === null ? 'o.finding_id = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)::uuid))' : 'o.scan_run_id = ?').'
             RETURNING f.status',
            [$this->context->id(), $runId ?? json_encode($findings, JSON_THROW_ON_ERROR)],
        );
    }

    /**
     * Avis et composants cités par les constats d'un lot.
     *
     * @param  array<string, array<string, mixed>>  $rows
     */
    private function catalogue(string $organizationId, array $rows): void
    {
        $advisories = $components = [];
        foreach ($rows as $row) {
            if ($row['class'] === 'cve') {
                $advisories[$row['rule_id']] = ['id' => (string) Str::uuid7(), 'advisory_id' => $row['rule_id'], 'run_id' => $row['run_id']] + array_intersect_key($row, ['aliases' => 0, 'severity' => 0, 'title' => 0]);
                $components[$row['identity_hash']] = ['id' => (string) Str::uuid7(), 'type' => 'library', 'identity_hash' => $row['identity_hash']] + $row['component'];
            }
        }
        if ($advisories === []) {
            return;
        }
        ComponentIdentity::insert($organizationId, json_encode(array_values($components), JSON_THROW_ON_ERROR));
        DB::insert(
            'INSERT INTO vulnerabilities AS v (id, organization_id, advisory_id, aliases, severity, title, knowledge_at)
             SELECT x.id, r.organization_id, x.advisory_id, x.aliases, x.severity, x.title, r.knowledge_at
             FROM jsonb_to_recordset(?::jsonb) AS x(id uuid, advisory_id text, aliases jsonb, severity text, title text, run_id uuid) JOIN scan_runs r ON r.organization_id = ? AND r.id = x.run_id
             ON CONFLICT (organization_id, advisory_id) DO UPDATE SET aliases = EXCLUDED.aliases, severity = EXCLUDED.severity, title = COALESCE(EXCLUDED.title, v.title), knowledge_at = EXCLUDED.knowledge_at, updated_at = clock_timestamp()
             WHERE EXCLUDED.knowledge_at > v.knowledge_at',
            [json_encode(array_values($advisories), JSON_THROW_ON_ERROR), $organizationId],
        );
    }

    /**
     * Identifiant canonique : la CVE si l'avis en déclare une, sinon l'identifiant d'origine. Jamais de rapprochement par description.
     *
     * @param  list<string>  $aliases
     */
    public static function advisory(string $ruleId, array $aliases): string
    {
        $cve = array_values(array_filter([$ruleId, ...$aliases], fn (string $id) => preg_match('/^CVE-\d{4}-\d{4,}$/D', $id) === 1));
        sort($cve);

        return in_array($ruleId, $cve, true) ? $ruleId : ($cve[0] ?? $ruleId);
    }
}
