<?php

declare(strict_types=1);

namespace App\Domain\Evaluation;

use App\Domain\Audit\Audit;
use App\Domain\Inventory\ComponentIdentity;
use App\Domain\Inventory\Coverage;
use App\Domain\Inventory\FindingLifecycle;
use App\Domain\Inventory\InvalidInventory;
use App\Domain\Inventory\InventoryReader;
use App\Domain\Inventory\InventoryWriter;
use App\Domain\Inventory\ScanEvidence;
use App\Domain\Maintenance\Refresh;
use App\Domain\Storage\Retention;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Crypto\Redactor;
use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Vulnérabilités d'une SBOM à une date donnée (ADR-029). Alimentée par les analyses de dépôt et par les recalculs.
 * Un recalcul ouvre ou confirme des constats de code ; il n'en résout jamais.
 *
 * @phpstan-import-type Run from Coverage
 * @phpstan-import-type Ecosystem from Qualification
 * @phpstan-import-type FindingLine from InventoryReader
 */
final class EvaluationIngestion
{
    /** Motifs qui mettent en cause le document lui-même. Tous les autres sont des pannes : l'import reste valable et sera relu. */
    private const array DOCUMENT_ERRORS = ['SUBJECT_MISMATCH', 'SBOM_INVALID', 'SBOM_UNSUPPORTED'];

    public function __construct(
        private readonly TenantContext $context,
        private readonly InventoryWriter $writer,
        private readonly FindingLifecycle $findings,
        private readonly Retention $retention,
        private readonly Refresh $refresh,
        private readonly Audit $audit,
    ) {}

    /**
     * L'analyse d'un dépôt évalue aussi son instantané : un déploiement de ce commit est donc aussitôt évaluable.
     *
     * @param  Run  $run
     */
    public function fromScan(object $scan, object $attempt, string $snapshotId, string $runId, array $run): void
    {
        $usable = in_array($run['status'], ['complete', 'partial'], true);
        $ecosystems = [];
        if ($usable) {
            $reason = $run['status'] === 'complete' ? null : strtolower($run['error_code'] ?? 'partial_coverage');
            $counted = DB::select("SELECT c.ecosystem, count(*) AS packages FROM snapshot_components x CROSS JOIN LATERAL (SELECT ecosystem, type FROM components WHERE organization_id = x.organization_id AND id = x.component_id OFFSET 0) c
                WHERE x.snapshot_id = ? AND c.type = 'library' GROUP BY 1", [$snapshotId]);
            $covered = array_merge($run['ecosystems'], array_diff(Qualification::SOURCE, array_column($counted, 'ecosystem')));
            $ecosystems = Qualification::apply(array_map(fn (object $c) => (object) ['ecosystem' => $c->ecosystem, 'packages' => (int) $c->packages, 'not_evaluated' => 0, 'reasons' => []], $counted), array_values(array_unique($covered)), $reason);
        }
        $id = (string) Str::uuid7();
        DB::insert(
            "INSERT INTO evaluations (id, organization_id, snapshot_id, job_id, origin, status, completeness, error_code, scanner_version, bundle_id, knowledge_at, ecosystems, limits, started_at, finished_at)
             VALUES (?, ?, ?, ?, 'scan', 'ingested', ?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?)",
            [$id, $this->context->id(), $snapshotId, $scan->job_id, $usable ? $run['status'] : 'error', $run['error_code'], $run['version'], $run['bundle_id'], $run['knowledge_at'],
                json_encode((object) $ecosystems, JSON_THROW_ON_ERROR), json_encode($run['unsupported'] === [] ? [] : ['ecosystem_unsupported'], JSON_THROW_ON_ERROR), $attempt->started_at, $attempt->finished_at],
        );
        if ($usable) {
            $this->fromObservations($id, $snapshotId, $runId);
            $this->withdraw($id, $snapshotId);
        }
        $this->refresh->mark($scan->application_id);
    }

    /** @return bool faux si l'organisation enregistre déjà un autre résultat */
    public function ingest(string $jobId, string $attemptId): bool
    {
        if (! DB::selectOne("SELECT pg_try_advisory_xact_lock(hashtextextended('ingest:' || ?, 0)) AS ok", [$this->context->id()])->ok) {
            return false;
        }
        $evaluation = $this->pending($jobId);
        if ($evaluation === null) {
            return true;
        }
        $attempt = DB::selectOne(
            "SELECT t.id, t.result, t.started_at, t.finished_at FROM job_attempts t JOIN jobs j ON j.organization_id = t.organization_id AND j.current_attempt_id = t.id
             WHERE t.id = ? AND t.job_id = ? AND t.status = 'succeeded' AND j.status = 'succeeded'", [$attemptId, $jobId],
        );
        try {
            $this->record($evaluation, $attempt ?? throw new InvalidInventory('ATTEMPT_INVALID'));
        } catch (InvalidInventory $e) {
            $this->close($evaluation, 'rejected', $e->errorCode);
        }
        $this->writer->keep($attemptId, $this->retention->settings()['report_days'], kind: 'inventory');

        return true;
    }

    public function abandon(string $jobId, string $status, string $code): void
    {
        $evaluation = $this->pending($jobId);
        if ($evaluation !== null) {
            $this->close($evaluation, $status, $code);
        }
    }

    /** @return bool vrai si l'évaluation est abandonnée après trop d'échecs techniques */
    public function failed(string $jobId): bool
    {
        $failures = DB::selectOne("UPDATE evaluations SET ingestion_failures = ingestion_failures + 1, updated_at = clock_timestamp() WHERE job_id = ? AND status = 'pending' RETURNING ingestion_failures AS n", [$jobId])->n ?? 0;
        if ($failures >= (int) config('guardian.inventory.max_failures')) {
            $this->abandon($jobId, 'failed', 'INGESTION_FAILED');
        }

        return $failures > 0;
    }

    private function pending(string $jobId): ?object
    {
        return DB::selectOne("SELECT e.id, e.job_id, e.snapshot_id, s.scope, s.resource_id, s.immutable_ref, s.content_hash, s.coverage, s.import_id, r.application_id AS owner_id FROM evaluations e
            JOIN snapshots s ON s.organization_id = e.organization_id AND s.id = e.snapshot_id JOIN resources r ON r.organization_id = s.organization_id AND r.id = s.resource_id
            WHERE e.job_id = ? AND e.status = 'pending' FOR UPDATE OF e", [$jobId]);
    }

    private function close(object $evaluation, string $status, string $code): void
    {
        DB::update('UPDATE evaluations SET status = ?, error_code = ?, updated_at = clock_timestamp() WHERE id = ?', [$status, $code, $evaluation->id]);
        if (in_array($code, self::DOCUMENT_ERRORS, true) && $evaluation->import_id !== null) {
            DB::update("UPDATE evidence_imports SET status = 'rejected', error_code = ?, updated_at = clock_timestamp() WHERE id = ? AND status = 'received'", [$code, $evaluation->import_id]);
        }
        $this->audit->system("evaluations.{$status}", 'evaluation', $evaluation->id, ['error_code' => $code]);
        $this->mark($evaluation);
    }

    private function record(object $evaluation, object $attempt): void
    {
        $result = json_decode($attempt->result, false, 32, JSON_THROW_ON_ERROR);
        $expected = DB::selectOne('SELECT parameters FROM jobs WHERE id = ?', [$evaluation->job_id]);
        if ($result->sbom_sha256 !== json_decode($expected->parameters)->sbom_sha256) {
            throw new InvalidInventory('SCOPE_MISMATCH');
        }
        $subject = $result->document->subject;
        if ($evaluation->scope === 'artifact' && $subject->digest !== null && $subject->digest !== "sha256:{$evaluation->immutable_ref}") {
            throw new InvalidInventory('SUBJECT_MISMATCH');
        }
        $scanner = $result->scanner;
        $usable = in_array($scanner->status, ['complete', 'partial'], true);
        $knowledge = isset($scanner->knowledge) ? CarbonImmutable::parse($scanner->knowledge->updated_at) : null;
        $finished = CarbonImmutable::parse($attempt->finished_at);
        if ($knowledge?->greaterThan($finished->addDay())) {
            throw new InvalidInventory('KNOWLEDGE_DATE_INVALID');
        }
        $counts = ['components' => $result->counts->components, 'findings' => $result->counts->findings];
        if ($counts['findings'] > 0 && (! $usable || $knowledge === null)) {
            throw new InvalidInventory('COVERAGE_INCONSISTENT');
        }
        $inventory = $this->writer->artifact($attempt->id, $result->artifacts->inventory, 'inventory.ndjson');
        foreach ($this->writer->lines($inventory, $counts) as $line) { // premier passage : tout est lu avant la moindre écriture
            if ($line['kind'] === 'finding' && $line['class'] !== 'cve') {
                throw new InvalidInventory('COVERAGE_INCONSISTENT');
            }
        }

        [$ecosystems, $limits] = $this->coverage($evaluation, $result, $scanner, $knowledge, $finished);
        $completeness = match (true) {
            ! $usable => 'error',
            $limits === [] && array_all($ecosystems, fn (array $e) => $e['state'] === 'complete') => 'complete',
            default => 'partial',
        };
        DB::update(
            "UPDATE evaluations SET status = 'ingested', completeness = ?, error_code = ?, scanner_version = ?, bundle_id = ?, knowledge_at = ?, ecosystems = ?::jsonb, limits = ?::jsonb, started_at = ?, finished_at = ?, updated_at = clock_timestamp() WHERE id = ?",
            [$completeness, $scanner->error_code ?? null, $scanner->version, $scanner->knowledge->bundle_id ?? null, $knowledge, json_encode((object) $ecosystems, JSON_THROW_ON_ERROR), json_encode($limits, JSON_THROW_ON_ERROR), $attempt->started_at, $attempt->finished_at, $evaluation->id],
        );
        if ($evaluation->import_id !== null) {
            $this->accept($evaluation, $result->document, $subject->digest !== null);
        }
        $runId = $this->run($evaluation, $attempt, $scanner, $completeness, $knowledge, $ecosystems);
        $branches = $this->branches($evaluation);
        $components = $lines = [];
        foreach ($this->writer->lines($inventory, $counts) as $line) {
            if ($line['kind'] === 'component') {
                // L'inventaire d'un dépôt vient de son analyse : le recalcul ne le réécrit pas.
                if ($evaluation->scope === 'artifact') {
                    $components[] = $line;
                }
            } else {
                $lines[] = $line;
            }
            if (count($components) === InventoryWriter::BATCH) {
                $this->writer->components($evaluation->snapshot_id, $components);
                $components = [];
            }
            if (count($lines) === InventoryWriter::BATCH) {
                $this->present($evaluation, $runId, $attempt, $branches, $lines);
                $lines = [];
            }
        }
        $this->writer->components($evaluation->snapshot_id, $components);
        $this->present($evaluation, $runId, $attempt, $branches, $lines);
        if ($usable) {
            $this->withdraw($evaluation->id, $evaluation->snapshot_id);
        }
        $this->audit->system('evaluations.ingested', 'evaluation', $evaluation->id, ['snapshot_id' => $evaluation->snapshot_id, 'completeness' => $completeness, 'findings' => $counts['findings']]);
        $this->mark($evaluation);
    }

    /** @return array{array<string, Ecosystem>, list<string>} couverture par écosystème, limites du document */
    private function coverage(object $evaluation, object $result, object $scanner, ?CarbonImmutable $knowledge, CarbonImmutable $finished): array
    {
        $limits = [];
        $source = json_decode($evaluation->coverage);
        $degraded = match (true) {
            $knowledge === null => 'knowledge_missing',
            $scanner->knowledge->stale || $knowledge->lessThan(Coverage::staleBefore($finished)) => 'knowledge_stale',
            $scanner->status === 'partial' => strtolower($scanner->error_code ?? 'partial_coverage'),
            $evaluation->scope === 'source' && $source->status !== 'complete' => 'source_inventory_partial',
            default => null,
        };
        if ($evaluation->scope === 'source') {
            $qualified = Qualification::SOURCE;
            if ($source->unsupported !== []) {
                $limits[] = 'ecosystem_unsupported';
            }
        } else {
            $document = $result->document;
            $qualified = Qualification::import($document->generator->name ?? null, $document->generator->version ?? null, $document->spec_version, $document->system->name ?? null);
            if ($qualified === []) {
                $limits[] = 'combination_not_qualified';
            }
            if ($document->subject->digest === null) {
                $limits[] = 'subject_unverified';
            }
            if ($document->system === null) {
                $limits[] = 'system_unknown';
            }
        }

        return [Qualification::apply($result->ecosystems, $qualified, $degraded), $limits];
    }

    private function accept(object $evaluation, object $document, bool $verified): void
    {
        $generator = $document->generator === null ? null : Redactor::tokens("{$document->generator->name} {$document->generator->version}");
        DB::update(
            "UPDATE evidence_imports SET status = 'accepted', error_code = NULL, generator = ?, spec_version = ?, subject_verified = ?, updated_at = clock_timestamp() WHERE id = ? AND status IN ('received', 'accepted')",
            [$generator, $document->spec_version, $verified ? 'true' : 'false', $evaluation->import_id],
        );
        DB::insert(
            "INSERT INTO sboms (id, organization_id, snapshot_id, artifact_id, format, spec_version, generator_version, sha256)
             SELECT ?, organization_id, ?, id, 'cyclonedx-json', ?, ?, sha256 FROM artifacts WHERE import_id = ? AND state = 'ready' ON CONFLICT (organization_id, snapshot_id, sha256) DO NOTHING",
            [(string) Str::uuid7(), $evaluation->snapshot_id, $document->spec_version, $generator ?? 'inconnu', $evaluation->import_id],
        );
    }

    /** @param array<string, Ecosystem> $ecosystems */
    private function run(object $evaluation, object $attempt, object $scanner, string $status, ?CarbonImmutable $knowledge, array $ecosystems): string
    {
        $covered = array_keys(array_filter($ecosystems, fn (array $e) => $e['state'] === 'complete'));
        DB::insert(
            "INSERT INTO scan_runs (id, organization_id, evaluation_id, snapshot_id, job_attempt_id, scanner, scanner_version, bundle_id, knowledge_at, started_at, completed_at, status, coverage, error_code)
             VALUES (?, ?, ?, ?, ?, 'trivy', ?, ?, ?, ?, ?, ?, ?::jsonb, ?)",
            [$id = (string) Str::uuid7(), $this->context->id(), $evaluation->id, $evaluation->snapshot_id, $attempt->id, $scanner->version, $scanner->knowledge->bundle_id ?? null, $knowledge, $attempt->started_at, $attempt->finished_at,
                $status, json_encode(['ecosystems' => $covered, 'unsupported' => []], JSON_THROW_ON_ERROR), $scanner->error_code ?? null],
        );

        return $id;
    }

    /**
     * Branches dont cet instantané est encore la dernière analyse. Un ancien commit n'apprend rien sur l'état actuel du code.
     *
     * @return list<object>
     */
    private function branches(object $evaluation): array
    {
        return $evaluation->scope !== 'source' ? [] : DB::select(
            "SELECT l.* FROM (SELECT DISTINCT ON (application_id, requested_ref) id, application_id, resource_id, requested_ref, snapshot_id FROM scans
                WHERE resource_id = ? AND status = 'ingested' ORDER BY application_id, requested_ref, started_at DESC, id DESC) l
             JOIN applications a ON a.id = l.application_id AND a.archived_at IS NULL WHERE l.snapshot_id = ?",
            [$evaluation->resource_id, $evaluation->snapshot_id],
        );
    }

    /**
     * @param  list<object>  $branches
     * @param  list<FindingLine>  $lines
     */
    private function present(object $evaluation, string $runId, object $attempt, array $branches, array $lines): void
    {
        if ($lines === []) {
            return;
        }
        $rows = [];
        foreach ($lines as $line) {
            $advisory = FindingLifecycle::advisory($line['rule_id'], $line['aliases']);
            $identity = ComponentIdentity::hash('library', $line['component']);
            $rows["{$advisory}|{$identity}"] = ['class' => 'cve', 'rule_id' => $advisory, 'run_id' => $runId, 'identity_hash' => $identity,
                'aliases' => array_values(array_unique(array_diff([$line['rule_id'], ...$line['aliases']], [$advisory]))),
                'severity' => $line['severity'], 'title' => $line['title'], 'component' => $line['component'], 'fixed_versions' => $line['fixed_versions']];
        }
        $this->findings->catalogue($this->context->id(), $rows);
        $this->store($evaluation->id, $evaluation->snapshot_id, json_encode(array_map(fn (array $r) => array_intersect_key($r, ['rule_id' => 0, 'identity_hash' => 0, 'severity' => 0, 'fixed_versions' => 0]), array_values($rows)), JSON_THROW_ON_ERROR));
        if ($branches === []) {
            return;
        }
        $located = $this->locate($evaluation->snapshot_id, $lines);
        foreach ($branches as $branch) {
            $this->findings->present(new ScanEvidence($branch->id, $branch->application_id, $branch->resource_id, $branch->requested_ref, $evaluation->snapshot_id, ['trivy' => $runId], $attempt->started_at, $attempt->finished_at), $located);
        }
    }

    /**
     * Une SBOM ne dit pas d'où vient un paquet : l'emplacement est repris de l'inventaire du même commit, sinon le constat existerait deux fois.
     *
     * @param  list<FindingLine>  $lines
     * @return list<FindingLine>
     */
    private function locate(string $snapshotId, array $lines): array
    {
        $hashes = array_values(array_unique(array_map(fn (array $l) => ComponentIdentity::hash('library', $l['component']), $lines)));
        $known = [];
        foreach (DB::select('SELECT h.hash AS identity_hash, x.locations FROM jsonb_array_elements_text(?::jsonb) AS h(hash) CROSS JOIN LATERAL (SELECT id, organization_id FROM components WHERE organization_id = ? AND identity_hash = h.hash OFFSET 0) c
            CROSS JOIN LATERAL (SELECT locations FROM snapshot_components WHERE organization_id = c.organization_id AND snapshot_id = ? AND component_id = c.id OFFSET 0) x', [json_encode($hashes, JSON_THROW_ON_ERROR), $this->context->id(), $snapshotId]) as $row) {
            $known[$row->identity_hash] = json_decode($row->locations, true);
        }
        $out = [];
        foreach ($lines as $line) {
            foreach (($known[ComponentIdentity::hash('library', $line['component'])] ?? []) ?: [$line['location']] as $location) {
                $out[] = ['location' => $location] + $line;
            }
        }

        return $out;
    }

    private function store(string $evaluationId, string $snapshotId, string $json): void
    {
        DB::insert(
            'INSERT INTO snapshot_vulnerabilities AS k (organization_id, snapshot_id, vulnerability_id, component_id, severity, fixed_versions, first_evaluation_id, last_evaluation_id)
             SELECT ?, ?, v.id, c.id, x.severity, x.fixed_versions, ?, ?
             FROM jsonb_to_recordset(?::jsonb) AS x(rule_id text, identity_hash text, severity text, fixed_versions jsonb)
             CROSS JOIN LATERAL (SELECT id FROM vulnerabilities WHERE organization_id = ? AND advisory_id = x.rule_id OFFSET 0) v
             CROSS JOIN LATERAL (SELECT id FROM components WHERE organization_id = ? AND identity_hash = x.identity_hash OFFSET 0) c
             '.self::KEEP_NEWER,
            [$this->context->id(), $snapshotId, $evaluationId, $evaluationId, $json, $this->context->id(), $this->context->id()],
        );
    }

    private function fromObservations(string $evaluationId, string $snapshotId, string $runId): void
    {
        DB::insert(
            "INSERT INTO snapshot_vulnerabilities AS k (organization_id, snapshot_id, vulnerability_id, component_id, severity, fixed_versions, first_evaluation_id, last_evaluation_id)
             SELECT DISTINCT ON (f.vulnerability_id, f.component_id) o.organization_id, ?, f.vulnerability_id, f.component_id, o.severity, o.fixed_versions, ?::uuid, ?::uuid
             FROM finding_observations o CROSS JOIN LATERAL (SELECT vulnerability_id, component_id, class FROM findings WHERE organization_id = o.organization_id AND id = o.finding_id OFFSET 0) f
             WHERE o.scan_run_id = ? AND o.state = 'present' AND f.class = 'cve' ORDER BY f.vulnerability_id, f.component_id
             ".self::KEEP_NEWER,
            [$snapshotId, $evaluationId, $evaluationId, $runId],
        );
    }

    // Les jointures LATERAL … OFFSET 0 imposent l'accès par clé : juste après une insertion massive, le planificateur n'a pas de statistiques.

    /** Une évaluation faite avec une base plus ancienne n'écrase pas ce que dit une plus récente. */
    private const string KEEP_NEWER = <<<'SQL'
        ON CONFLICT (snapshot_id, organization_id, vulnerability_id, component_id) DO UPDATE SET severity = EXCLUDED.severity, fixed_versions = EXCLUDED.fixed_versions, last_evaluation_id = EXCLUDED.last_evaluation_id, withdrawn_at = NULL
        WHERE (SELECT n.knowledge_at >= o.knowledge_at FROM evaluations n, evaluations o WHERE n.id = EXCLUDED.last_evaluation_id AND o.id = k.last_evaluation_id)
        SQL;

    /** Avis disparu de la base, sur un contenu identique. Seul un écosystème entièrement évalué permet de le dire. */
    private function withdraw(string $evaluationId, string $snapshotId): void
    {
        DB::update(
            "UPDATE snapshot_vulnerabilities k SET withdrawn_at = n.finished_at FROM evaluations n, evaluations o
             WHERE k.snapshot_id = ? AND k.withdrawn_at IS NULL AND n.id = ? AND o.id = k.last_evaluation_id AND o.id <> n.id
               AND n.knowledge_at >= o.knowledge_at AND n.ecosystems -> (SELECT c.ecosystem FROM components c WHERE c.organization_id = k.organization_id AND c.id = k.component_id) ->> 'state' = 'complete'
               AND (n.scanner_version = o.scanner_version OR (n.scanner_version ~ '^\\d{1,6}(\\.\\d{1,6}){0,3}$' AND o.scanner_version ~ '^\\d{1,6}(\\.\\d{1,6}){0,3}$'
                 AND string_to_array(n.scanner_version, '.')::int[] >= string_to_array(o.scanner_version, '.')::int[]))",
            [$snapshotId, $evaluationId],
        );
    }

    private function mark(object $evaluation): void
    {
        $applications = $evaluation->owner_id !== null ? [$evaluation->owner_id]
            : DB::table('scans')->where('snapshot_id', $evaluation->snapshot_id)->distinct()->pluck('application_id')->all();
        foreach ($applications as $id) {
            $this->refresh->mark($id);
        }
    }
}
