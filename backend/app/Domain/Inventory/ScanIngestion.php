<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use App\Domain\Audit\Audit;
use App\Domain\Evaluation\EvaluationIngestion;
use App\Domain\Storage\Retention;
use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Storage\ArtifactStorage;
use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Enregistre le résultat d'une analyse. Tout se passe dans la transaction de l'événement outbox qui la déclenche :
 * l'inventaire apparaît en entier ou pas du tout, et un événement rejoué ne trouve plus d'analyse en attente.
 *
 * @phpstan-import-type Run from Coverage
 */
final class ScanIngestion
{
    public function __construct(
        private readonly TenantContext $context,
        private readonly ArtifactStorage $storage,
        private readonly InventoryWriter $writer,
        private readonly EvaluationIngestion $evaluations,
        private readonly FindingLifecycle $findings,
        private readonly Audit $audit,
        private readonly Retention $retention,
    ) {}

    /** @return bool faux si une autre analyse de l'organisation est en cours d'enregistrement : à représenter plus tard */
    public function ingest(string $jobId, string $attemptId): bool
    {
        // Un enregistrement à la fois par organisation : les analyses simultanées partagent composants et constats.
        if (! DB::selectOne("SELECT pg_try_advisory_xact_lock(hashtextextended('ingest:' || ?, 0)) AS ok", [$this->context->id()])->ok) {
            return false;
        }
        $scan = DB::selectOne("SELECT * FROM scans WHERE job_id = ? AND status = 'pending' FOR UPDATE", [$jobId]);
        if ($scan === null) {
            return true;
        }
        $attempt = DB::selectOne(
            "SELECT t.id, t.result, t.started_at, t.finished_at FROM job_attempts t JOIN jobs j ON j.organization_id = t.organization_id AND j.current_attempt_id = t.id
             WHERE t.id = ? AND t.job_id = ? AND t.status = 'succeeded' AND j.status = 'succeeded'", [$attemptId, $jobId],
        );
        try {
            $this->record($scan, $attempt ?? throw new InvalidInventory('ATTEMPT_INVALID'));
        } catch (InvalidInventory $e) {
            $this->close($scan->id, 'rejected', $e->errorCode);
            $this->writer->keep($attemptId, $this->retention->settings()['report_days']);
        }

        return true;
    }

    /** Fin sans résultat exploitable : mission échouée ou annulée, ou enregistrement impossible. */
    public function abandon(string $jobId, string $status, string $code): void
    {
        $scan = DB::selectOne("SELECT id FROM scans WHERE job_id = ? AND status = 'pending' FOR UPDATE", [$jobId]);
        if ($scan !== null) {
            $this->close($scan->id, $status, $code);
            DB::update(
                "UPDATE artifacts SET expires_at = clock_timestamp() + make_interval(days => ?) WHERE state = 'ready' AND job_attempt_id IN (SELECT id FROM job_attempts WHERE job_id = ?)",
                [$this->retention->settings()['report_days'], $jobId],
            );
        }
    }

    private function close(string $scanId, string $status, string $code): void
    {
        DB::update('UPDATE scans SET status = ?, error_code = ?, updated_at = clock_timestamp() WHERE id = ?', [$status, $code, $scanId]);
        $this->audit->system("scans.{$status}", 'scan', $scanId, ['error_code' => $code]);
    }

    private function record(object $scan, object $attempt): void
    {
        $result = json_decode($attempt->result, false, 32, JSON_THROW_ON_ERROR);
        if ($result->profile !== $scan->profile || $result->snapshot->requested_ref !== $scan->requested_ref) {
            throw new InvalidInventory('SCOPE_MISMATCH');
        }
        $finished = CarbonImmutable::parse($attempt->finished_at);
        $runs = Coverage::runs($scan->profile, $result, $finished);
        $inventory = $this->writer->artifact($attempt->id, $result->artifacts->inventory, 'inventory.ndjson');
        $sbom = $result->artifacts->sbom === null ? null : $this->writer->artifact($attempt->id, $result->artifacts->sbom, 'sbom.cdx.json');
        $specVersion = $sbom === null ? null : $this->sbomVersion($sbom);
        $counts = ['components' => $result->counts->components, 'findings' => $result->counts->findings];

        // Premier passage : tout est vérifié avant la moindre écriture.
        $content = $this->verify($inventory, $counts, $runs);
        $snapshotId = $this->snapshot($scan, $attempt, $result->snapshot, $runs, $content['hash']);
        DB::update(
            "UPDATE scans SET status = 'ingested', completeness = ?, job_attempt_id = ?, snapshot_id = ?, started_at = ?, finished_at = ?, warnings = ?::jsonb, updated_at = clock_timestamp() WHERE id = ?",
            [Coverage::completeness($runs), $attempt->id, $snapshotId, $attempt->started_at, $attempt->finished_at, json_encode($result->warnings, JSON_THROW_ON_ERROR), $scan->id],
        );
        $runIds = $this->runs($scan->id, $snapshotId, $attempt, $runs);
        if ($sbom !== null) {
            DB::insert(
                "INSERT INTO sboms (id, organization_id, snapshot_id, artifact_id, format, spec_version, generator_version, sha256) VALUES (?, ?, ?, ?, 'cyclonedx-json', ?, ?, ?)
                 ON CONFLICT (organization_id, snapshot_id, sha256) DO NOTHING",
                [(string) Str::uuid7(), $this->context->id(), $snapshotId, $sbom->id, $specVersion, $this->find($runs, 'syft')['version'], $sbom->sha256],
            );
        }

        // Second passage : écriture par lots.
        $evidence = new ScanEvidence($scan->id, $scan->application_id, $scan->resource_id, $scan->requested_ref, $snapshotId, $runIds, $attempt->started_at, $attempt->finished_at);
        $new = 0;
        $components = [];
        $findings = [];
        foreach ($this->writer->lines($inventory, $counts) as $line) {
            if ($line['kind'] === 'component') {
                $components[] = $line;
            } else {
                $findings[] = $line;
            }
            if (count($components) === InventoryWriter::BATCH) {
                $this->writer->components($snapshotId, $components);
                $components = [];
            }
            if (count($findings) === InventoryWriter::BATCH) {
                $new += $this->findings->present($evidence, $findings);
                $findings = [];
            }
        }
        $this->writer->components($snapshotId, $components);
        $new += $this->findings->present($evidence, $findings);
        $outcome = $this->findings->absent($evidence);
        $this->evaluations->fromScan($scan, $attempt, $snapshotId, $runIds['trivy'], $this->find($runs, 'trivy'));
        DB::update('UPDATE scans SET counts = ?::jsonb WHERE id = ?', [json_encode($content['counts'] + ['new' => $new] + $outcome, JSON_THROW_ON_ERROR), $scan->id]);
        $this->writer->keep($attempt->id, $this->retention->settings()['report_days'], $inventory->id, 'inventory');
        if ($sbom !== null) {
            $this->writer->keep($attempt->id, $this->retention->settings()['evidence_days'], $sbom->id, 'sbom');
        }
        $this->audit->system('scans.ingested', 'scan', $scan->id, ['snapshot_id' => $snapshotId, 'completeness' => Coverage::completeness($runs)] + $outcome + ['new' => $new]);
    }

    private function sbomVersion(object $artifact): string
    {
        $json = (string) stream_get_contents($stream = $this->storage->read($artifact->object_key));
        fclose($stream);
        if (! hash_equals($artifact->sha256, hash('sha256', $json))) {
            throw new InvalidInventory('ARTIFACT_CORRUPTED');
        }
        // json_validate ne construit pas le document : un SBOM de 20 Mio ne sature pas la mémoire du processus.
        if (! json_validate($json, 32) || ! str_contains(substr($json, 0, 4096), '"bomFormat":"CycloneDX"') || preg_match('/"specVersion":"(1\.6)"/', substr($json, -4096), $m) !== 1) {
            throw new InvalidInventory('SBOM_INVALID');
        }

        return $m[1];
    }

    /**
     * @param  array{components: int, findings: int}  $counts
     * @param  list<Run>  $runs
     * @return array{hash: string, counts: array<string, int>}
     */
    private function verify(object $artifact, array $counts, array $runs): array
    {
        // La couverture fait partie de la preuve : un même commit analysé autrement donne un autre instantané.
        $hash = hash_init('sha256');
        hash_update($hash, json_encode($this->inventoryCoverage($runs), JSON_THROW_ON_ERROR));
        $total = ['library' => 0, 'platform' => 0, 'cve' => 0, 'secret' => 0];
        foreach ($this->writer->lines($artifact, $counts) as $line) {
            if ($line['kind'] === 'component') {
                hash_update($hash, json_encode($line, JSON_THROW_ON_ERROR)."\n");
                $total[$line['type']]++;
            } else {
                $total[$line['class']]++;
            }
        }
        foreach (['cve' => 'trivy', 'secret' => 'gitleaks'] as $class => $scanner) {
            if ($total[$class] > 0 && ! in_array($this->find($runs, $scanner)['status'], ['complete', 'partial'], true)) {
                throw new InvalidInventory('COVERAGE_INCONSISTENT');
            }
        }
        if ($total['cve'] > 0 && $this->find($runs, 'trivy')['knowledge_at'] === null) {
            throw new InvalidInventory('COVERAGE_INCONSISTENT'); // des CVE sans base identifiée ne sont pas vérifiables
        }

        return ['hash' => hash_final($hash), 'counts' => ['libraries' => $total['library'], 'platforms' => $total['platform'], 'cve' => $total['cve'], 'secret' => $total['secret']]];
    }

    /**
     * @param  list<Run>  $runs
     * @return Run
     */
    private function find(array $runs, string $name): array
    {
        return array_find($runs, fn (array $r) => $r['name'] === $name) ?? throw new InvalidInventory('COVERAGE_INCONSISTENT');
    }

    /**
     * @param  list<Run>  $runs
     * @return array<string, mixed>
     */
    private function inventoryCoverage(array $runs): array
    {
        $syft = $this->find($runs, 'syft');

        return ['generator' => 'syft '.$syft['version'], 'status' => $syft['status'], 'ecosystems' => $syft['ecosystems'], 'unsupported' => $syft['unsupported']];
    }

    /** @param list<Run> $runs */
    private function snapshot(object $scan, object $attempt, object $source, array $runs, string $contentHash): string
    {
        DB::insert(
            'INSERT INTO snapshots (id, organization_id, resource_id, scope, immutable_ref, content_hash, captured_at, job_attempt_id, coverage) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb)
             ON CONFLICT (organization_id, resource_id, scope, immutable_ref, platform, content_hash) DO NOTHING',
            [(string) Str::uuid7(), $this->context->id(), $scan->resource_id, $source->scope, $source->immutable_ref, $contentHash, $source->captured_at, $attempt->id, json_encode($this->inventoryCoverage($runs), JSON_THROW_ON_ERROR)],
        );

        return DB::selectOne('SELECT id FROM snapshots WHERE resource_id = ? AND scope = ? AND immutable_ref = ? AND platform IS NULL AND content_hash = ?',
            [$scan->resource_id, $source->scope, $source->immutable_ref, $contentHash])->id;
    }

    /**
     * @param  list<Run>  $runs
     * @return array<string, string> identifiant par scanner
     */
    private function runs(string $scanId, string $snapshotId, object $attempt, array $runs): array
    {
        $ids = [];
        foreach ($runs as $run) {
            $ids[$run['name']] = (string) Str::uuid7();
            DB::insert(
                'INSERT INTO scan_runs (id, organization_id, scan_id, snapshot_id, job_attempt_id, scanner, scanner_version, bundle_id, knowledge_at, started_at, completed_at, status, coverage, error_code)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?)',
                [$ids[$run['name']], $this->context->id(), $scanId, $snapshotId, $attempt->id, $run['name'], $run['version'], $run['bundle_id'], $run['knowledge_at'], $attempt->started_at, $attempt->finished_at,
                    $run['status'], json_encode(['ecosystems' => $run['ecosystems'], 'unsupported' => $run['unsupported']], JSON_THROW_ON_ERROR), $run['error_code']],
            );
        }

        return $ids;
    }
}
