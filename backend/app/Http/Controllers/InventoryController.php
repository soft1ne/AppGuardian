<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Applications\Application;
use App\Domain\Audit\Audit;
use App\Domain\Inventory\Component;
use App\Domain\Inventory\Coverage;
use App\Domain\Inventory\Finding;
use App\Domain\Inventory\FindingObservation;
use App\Domain\Inventory\Scan;
use App\Domain\Inventory\ScanLauncher;
use App\Domain\Inventory\Snapshot;
use App\Http\Present;
use App\Infrastructure\Persistence\CursorPage;
use App\Infrastructure\Persistence\Idempotency;
use App\Infrastructure\Storage\ArtifactStorage;
use App\Support\Problem;
use Carbon\CarbonImmutable;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Symfony\Component\HttpFoundation\StreamedResponse;

/** Analyses, inventaire et constats. Aucune de ces réponses ne vaut conformité. */
final class InventoryController
{
    public function __construct(private readonly Idempotency $idempotency) {}

    public function scans(Request $request): JsonResponse
    {
        $query = $this->scanQuery()->where('scans.application_id', $this->application($request)->id);
        if (is_string($resource = $request->query('resource_id'))) {
            $query->where('scans.resource_id', $resource);
        }

        return CursorPage::respond($request, $query, Present::scan(...));
    }

    public function launch(Request $request, ScanLauncher $launcher): JsonResponse
    {
        $present = fn (string $id): array => Present::scan($this->scanQuery()->findOrFail($id));

        return $this->idempotency->create($request, function () use ($request, $launcher, $present): array {
            $application = $this->application($request);
            if ($application->archived_at !== null) {
                throw Problem::conflict('APPLICATION_ARCHIVED', 'Application archivée');
            }
            $body = $request->attributes->get('contract.body');
            $id = $launcher->launch($application->id, $body->resource_id, $body->ref ?? null, $body->profile ?? 'source-standard-v1');

            return [$id, $present($id)];
        }, $present, 202);
    }

    public function scan(Request $request): JsonResponse
    {
        $scan = $this->scanQuery()->findOrFail($request->route('scan'));
        $counts = json_decode((string) $scan->getRawOriginal('counts'), true) + array_fill_keys(['libraries', 'platforms', 'cve', 'secret', 'new', 'resolved', 'unknown'], 0);
        $stale = Coverage::staleBefore(CarbonImmutable::now());
        $runs = DB::table('scan_runs')->where('scan_id', $scan->id)->orderByRaw("array_position(ARRAY['syft', 'trivy', 'gitleaks', 'eol'], scanner)")->get();
        $artifacts = DB::table('artifacts')->where('job_attempt_id', $scan->getAttribute('job_attempt_id'))->whereIn('kind', ['inventory', 'sbom'])->orderBy('kind')->get(['id', 'kind', 'size_bytes', 'sha256', 'state']);

        return new JsonResponse(['data' => Present::scan($scan) + [
            'warnings' => json_decode((string) $scan->getRawOriginal('warnings')),
            'scanners' => $runs->map(function (object $r) use ($stale): array {
                $coverage = json_decode($r->coverage);

                return [
                    'name' => $r->scanner, 'version' => $r->scanner_version, 'status' => $r->status, 'error_code' => $r->error_code, 'ecosystems' => $coverage->ecosystems, 'unsupported' => $coverage->unsupported,
                    'bundle_id' => $r->bundle_id, 'knowledge_updated_at' => Present::time($r->knowledge_at), 'stale' => $r->knowledge_at !== null && CarbonImmutable::parse($r->knowledge_at)->lessThan($stale),
                ];
            }),
            'counts' => $counts,
            'artifacts' => $artifacts->map(fn (object $a) => ['id' => $a->id, 'kind' => $a->kind, 'size_bytes' => (int) $a->size_bytes, 'sha256' => $a->sha256, 'available' => $a->state === 'ready']),
        ]]);
    }

    public function snapshots(Request $request): JsonResponse
    {
        $application = $this->application($request);
        $query = Snapshot::query()->join('resources as r', fn ($j) => $j->on('r.organization_id', 'snapshots.organization_id')->on('r.id', 'snapshots.resource_id'))
            // Un dépôt partagé entre applications ne montre ici que les analyses de celle-ci.
            ->whereExists(fn ($q) => $q->from('scans as s')->whereColumn('s.organization_id', 'snapshots.organization_id')->whereColumn('s.snapshot_id', 'snapshots.id')->where('s.application_id', $application->id))
            ->select('snapshots.*', 'r.display_name as resource_name')
            ->selectRaw('(SELECT count(*) FROM snapshot_components c WHERE c.organization_id = snapshots.organization_id AND c.snapshot_id = snapshots.id) AS components')
            ->selectRaw('(SELECT artifact_id FROM sboms b WHERE b.organization_id = snapshots.organization_id AND b.snapshot_id = snapshots.id ORDER BY b.created_at DESC LIMIT 1) AS sbom_artifact_id');
        foreach (['resource_id', 'scope'] as $filter) {
            if (is_string($value = $request->query($filter))) {
                $query->where("snapshots.{$filter}", $value);
            }
        }

        return CursorPage::respond($request, $query, Present::snapshot(...));
    }

    public function components(Request $request): JsonResponse
    {
        $application = $this->application($request);
        // Par défaut : la dernière analyse exploitable de chaque dépôt, sur sa référence par défaut.
        $scans = DB::table('scans as s')->join('resources as r', fn ($j) => $j->on('r.organization_id', 's.organization_id')->on('r.id', 's.resource_id'))
            ->where('s.application_id', $application->id)->where('s.status', 'ingested');
        $snapshots = is_string($id = $request->query('snapshot_id'))
            ? $scans->where('s.snapshot_id', $id)->distinct()->pluck('s.snapshot_id')->all()
            : $scans->whereColumn('s.requested_ref', 'r.default_ref')->orderBy('s.resource_id')->orderByDesc('s.started_at')->orderByDesc('s.id')->selectRaw('DISTINCT ON (s.resource_id) s.snapshot_id')->pluck('snapshot_id')->all();
        if (is_string($id) && $snapshots === []) {
            throw Problem::notFound();
        }
        $list = json_encode(array_values(array_unique($snapshots)), JSON_THROW_ON_ERROR);
        $query = Component::query()->select('components.*')
            ->whereRaw('EXISTS (SELECT FROM snapshot_components x WHERE x.organization_id = components.organization_id AND x.component_id = components.id AND x.snapshot_id = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)::uuid)))', [$list])
            ->selectRaw('(SELECT COALESCE(jsonb_agg(DISTINCT l), \'[]\') FROM snapshot_components x, jsonb_array_elements(x.locations) l WHERE x.organization_id = components.organization_id AND x.component_id = components.id AND x.snapshot_id = ANY(ARRAY(SELECT jsonb_array_elements_text(?::jsonb)::uuid))) AS locations', [$list])
            ->selectRaw("(SELECT count(*) FROM findings f WHERE f.organization_id = components.organization_id AND f.component_id = components.id AND f.application_id = ? AND f.status = 'open') AS open_findings", [$application->id]);
        if (is_string($type = $request->query('type'))) {
            $query->where('components.type', $type);
        }
        $this->search($query, $request, ['components.name', 'components.purl']);

        return CursorPage::respond($request, $query, Present::component(...), 'name', 'text', ascending: true);
    }

    public function findings(Request $request): JsonResponse
    {
        $query = $this->findingQuery()->where('findings.severity_rank', '>', 0); // toujours vrai : condition de l'index partiel qui porte l'ordre
        foreach (['application_id', 'resource_id', 'class', 'severity', 'status'] as $filter) {
            if (is_string($value = $request->query($filter))) {
                $query->where("findings.{$filter}", $value);
            }
        }
        if ($request->query('fixable') === 'true') {
            $query->whereRaw("findings.fixed_versions <> '[]'::jsonb");
        }
        $this->search($query, $request, ['findings.rule_id', 'c.name', 'findings.location']);

        return CursorPage::respond($request, $query, Present::finding(...), 'severity_rank', 'smallint');
    }

    public function finding(Request $request): JsonResponse
    {
        return new JsonResponse(['data' => Present::finding($this->findingQuery()->findOrFail($request->route('finding')))]);
    }

    public function observations(Request $request): JsonResponse
    {
        $finding = Finding::query()->findOrFail($request->route('finding'));
        $query = FindingObservation::query()->where('finding_observations.finding_id', $finding->id)
            ->join('scan_runs as r', fn ($j) => $j->on('r.organization_id', 'finding_observations.organization_id')->on('r.id', 'finding_observations.scan_run_id'))
            ->join('snapshots as s', fn ($j) => $j->on('s.organization_id', 'finding_observations.organization_id')->on('s.id', 'finding_observations.snapshot_id'))
            ->select('finding_observations.*', 'r.scan_id', 'r.scanner', 'r.scanner_version', 'r.knowledge_at', 's.immutable_ref as commit');

        return CursorPage::respond($request, $query, Present::observation(...), 'observed_at');
    }

    /** L'empreinte est revérifiée avant l'envoi : un fichier altéré dans le stockage n'est jamais présenté comme une preuve. */
    public function download(Request $request, ArtifactStorage $storage, Audit $audit): StreamedResponse
    {
        $artifact = DB::table('artifacts')->where('id', $request->route('artifact'))->where('state', 'ready')->whereIn('kind', ['inventory', 'sbom'])->first() ?? throw Problem::notFound();
        $stream = $storage->read($artifact->object_key);
        $hash = hash_init('sha256');
        hash_update_stream($hash, $stream);
        if (! hash_equals($artifact->sha256, hash_final($hash)) || ! rewind($stream)) {
            throw new Problem(503, 'ARTIFACT_CORRUPTED', 'Preuve altérée ou illisible');
        }
        $audit->user('artifacts.downloaded', 'artifact', $artifact->id, ['kind' => $artifact->kind]);

        return new StreamedResponse(function () use ($stream): void {
            fpassthru($stream);
            fclose($stream);
        }, 200, [
            'Content-Type' => 'application/octet-stream', 'Content-Length' => (string) $artifact->size_bytes, 'X-Content-SHA256' => $artifact->sha256, 'Cache-Control' => 'private, no-store',
            'Content-Disposition' => 'attachment; filename="'.($artifact->kind === 'sbom' ? 'sbom.cdx.json' : 'inventory.ndjson').'"',
        ]);
    }

    private function application(Request $request): Application
    {
        return Application::query()->findOrFail((string) $request->route('application'));
    }

    /**
     * @template M of \Illuminate\Database\Eloquent\Model
     *
     * @param  Builder<M>  $query
     * @param  list<string>  $columns
     */
    private function search(Builder $query, Request $request, array $columns): void
    {
        if (is_string($q = $request->query('q')) && $q !== '' && ! Str::contains($q, "\0")) {
            $pattern = '%'.addcslashes($q, '%_\\').'%';
            $query->where(function (Builder $w) use ($columns, $pattern): void {
                foreach ($columns as $column) {
                    $w->orWhere($column, 'ilike', $pattern);
                }
            });
        }
    }

    /** @return Builder<Scan> */
    private function scanQuery(): Builder
    {
        return Scan::query()->join('jobs as j', fn ($q) => $q->on('j.organization_id', 'scans.organization_id')->on('j.id', 'scans.job_id'))
            ->join('resources as r', fn ($q) => $q->on('r.organization_id', 'scans.organization_id')->on('r.id', 'scans.resource_id'))
            ->leftJoin('snapshots as s', fn ($q) => $q->on('s.organization_id', 'scans.organization_id')->on('s.id', 'scans.snapshot_id'))
            ->select('scans.*', 'j.status as job_status', 'r.display_name as resource_name', 's.immutable_ref as commit');
    }

    /** @return Builder<Finding> */
    private function findingQuery(): Builder
    {
        return Finding::query()->join('applications as a', fn ($q) => $q->on('a.organization_id', 'findings.organization_id')->on('a.id', 'findings.application_id'))
            ->join('resources as r', fn ($q) => $q->on('r.organization_id', 'findings.organization_id')->on('r.id', 'findings.resource_id'))
            ->leftJoin('components as c', fn ($q) => $q->on('c.organization_id', 'findings.organization_id')->on('c.id', 'findings.component_id'))
            ->leftJoin('vulnerabilities as v', fn ($q) => $q->on('v.organization_id', 'findings.organization_id')->on('v.id', 'findings.vulnerability_id'))
            ->select('findings.*', 'a.name as application_name', 'r.display_name as resource_name', 'c.ecosystem', 'c.name as component_name', 'c.version as component_version', 'c.purl', 'v.aliases', 'v.title');
    }
}
