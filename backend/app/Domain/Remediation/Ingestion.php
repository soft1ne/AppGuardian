<?php

declare(strict_types=1);

namespace App\Domain\Remediation;

use App\Domain\Audit\Audit;
use App\Domain\Inventory\InvalidInventory;
use App\Domain\Inventory\InventoryWriter;
use App\Domain\Inventory\ScanLauncher;
use App\Domain\Storage\Retention;
use App\Infrastructure\Persistence\CanonicalJson;
use App\Support\Problem;
use Carbon\CarbonImmutable;
use Illuminate\Support\Facades\DB;

/** Effets des quatre missions de correction. Un événement rejoué, ou dépassé par une révision plus récente, ne change rien. */
final class Ingestion
{
    public function __construct(
        private readonly Workflow $workflow,
        private readonly Control $control,
        private readonly Policy $policy,
        private readonly InventoryWriter $artifacts,
        private readonly Retention $retention,
        private readonly ScanLauncher $scans,
        private readonly Audit $audit,
    ) {}

    /** @param ?string $code null : mission réussie */
    public function apply(string $type, string $jobId, ?string $attemptId, ?string $code): void
    {
        match ($type) {
            'remediation.resolve' => $this->resolved($jobId, $attemptId, $code),
            'remediation.verify' => $this->verified($jobId, $attemptId, $code),
            'change.publish' => $this->published($jobId, $attemptId, $code),
            'change.observe' => $this->observed($jobId, $attemptId, $code),
            default => null,
        };
    }

    private function resolved(string $jobId, ?string $attemptId, ?string $code): void
    {
        $running = $this->control->running();
        [$r, $v] = $this->current('resolve_job_id', $jobId, 'preparing');
        if ($r === null) {
            return;
        }
        if ($code !== null) {
            $this->stop($r, $code);

            return;
        }
        $result = $this->result($attemptId);
        if ($result->outcome === 'blocked') {
            $this->status($r, 'blocked', $result->reason, $result->subject);

            return;
        }
        if (! $running) {
            $this->status($r, 'cancelled', 'stopped');

            return;
        }
        $p = $result->proposal;
        try {
            $this->artifacts->artifact((string) $attemptId, $p->change_set_artifact_id, 'change-set.json');
            $this->artifacts->artifact((string) $attemptId, $p->patch_artifact_id, 'correctif.diff');
        } catch (InvalidInventory) {
            $this->status($r, 'blocked', 'artifact_missing');

            return;
        }
        if ($result->base_commit !== $v->base_commit) {
            $this->status($r, 'blocked', 'scope_mismatch');

            return;
        }
        $days = $this->retention->settings()['evidence_days'];
        $this->artifacts->keep((string) $attemptId, $days, $p->change_set_artifact_id, 'change_set');
        $this->artifacts->keep((string) $attemptId, $days, $p->patch_artifact_id, 'patch');
        DB::update('UPDATE remediation_revisions SET change_set_artifact_id = ?, patch_artifact_id = ?, content_digest = ?, files = ?::jsonb, changes = ?::jsonb WHERE id = ?',
            [$p->change_set_artifact_id, $p->patch_artifact_id, $p->content_digest, json_encode($p->files, JSON_THROW_ON_ERROR), json_encode($p->changes, JSON_THROW_ON_ERROR), $v->id]);
        try {
            $job = $this->workflow->verify($r, $this->workflow->revision($r), DB::table('jobs')->where('id', $jobId)->value('pool_id'));
        } catch (Problem $e) { // le pool n'autorise plus la vérification : rien n'est présenté comme vérifié
            $this->status($r, 'blocked', 'verification_unavailable', strtolower($e->problemCode));

            return;
        }
        DB::update('UPDATE remediation_revisions SET verify_job_id = ? WHERE id = ?', [$job, $v->id]);
        $this->status($r, 'verifying');
    }

    private function verified(string $jobId, ?string $attemptId, ?string $code): void
    {
        $running = $this->control->running();
        [$r, $v] = $this->current('verify_job_id', $jobId, 'verifying');
        if ($r === null) {
            return;
        }
        if ($code !== null) {
            $this->stop($r, $code);

            return;
        }
        if (! $running) {
            $this->status($r, 'cancelled', 'stopped');

            return;
        }
        $result = $this->result($attemptId);
        if ($result->base_commit !== $v->base_commit) {
            $this->status($r, 'blocked', 'scope_mismatch');

            return;
        }
        $policy = $this->policy->current();
        $proposal = (object) ['content_digest' => $v->content_digest, 'changes' => json_decode($v->changes)];
        $recent = json_decode($v->exceptions);
        $judged = Judge::decide($result, $proposal, $r->package, $r->major, $recent !== [], $policy['rules'], $this->policy->exceptions($r->ecosystem), CarbonImmutable::parse($result->finished_at));
        $exceptions = array_values(array_unique([...$recent, ...$judged['exceptions']]));
        $changeSet = DB::table('artifacts')->where('id', $v->change_set_artifact_id)->value('sha256');
        $digest = hash('sha256', CanonicalJson::encode((object) [
            'remediation_id' => $r->id, 'revision' => (int) $v->number, 'connection_id' => $v->connection_id, 'project_key' => $v->project_key, 'target_ref' => $v->target_ref, 'base_commit' => $v->base_commit,
            'package' => $r->package, 'to' => $r->to_version, 'files' => json_decode($v->files), 'content_digest' => $v->content_digest, 'change_set_sha256' => $changeSet,
            'verdict' => $judged['verdict'], 'checks' => $judged['checks'], 'policy_version' => $policy['version'], 'exceptions' => $exceptions,
        ]));
        DB::update('UPDATE remediation_revisions SET verdict = ?, checks = ?::jsonb, risks = ?::jsonb, analysis = ?::jsonb, vulnerabilities = ?::jsonb, repository = ?::jsonb, policy_version = ?, exceptions = ?::jsonb, context_digest = ?, judged_at = clock_timestamp() WHERE id = ?', [
            $judged['verdict'], json_encode($judged['checks'], JSON_THROW_ON_ERROR), json_encode($judged['risks'], JSON_THROW_ON_ERROR), json_encode($result->analysis, JSON_THROW_ON_ERROR),
            $result->vulnerabilities === null ? null : json_encode($result->vulnerabilities, JSON_THROW_ON_ERROR), json_encode($result->repository, JSON_THROW_ON_ERROR), $policy['version'], json_encode($exceptions, JSON_THROW_ON_ERROR), $digest, $v->id,
        ]);
        $this->audit->system('remediations.judged', 'remediation', $r->id, ['revision' => (int) $v->number, 'verdict' => $judged['verdict'], 'policy_version' => $policy['version'], 'context_digest' => $digest]);
        if (! $judged['current']) {
            $this->stale($r);
        } elseif ($judged['verdict'] === 'verified') {
            $this->status($r, 'verified');
        } else {
            $this->status($r, 'blocked', Judge::reason($judged['checks']), array_find($judged['checks'], fn (array $c) => in_array($c['state'], ['failed', 'unknown'], true) && $c['details'] !== [])['details'][0] ?? null);
        }
    }

    /** Quoi que dise le publicateur, l'état vient de la relecture de l'hôte Git. */
    private function published(string $jobId, ?string $attemptId, ?string $code): void
    {
        $action = DB::selectOne("SELECT id, remediation_id FROM external_actions WHERE job_id = ? AND status = 'requested'", [$jobId]);
        if ($action === null) {
            return;
        }
        $r = $this->workflow->lock($action->remediation_id);
        $receipt = $code === null ? json_encode(array_diff_key((array) $this->result($attemptId), ['finished_at' => 0]), JSON_THROW_ON_ERROR) : null;
        DB::update("UPDATE external_actions SET status = 'uncertain', receipt = ?::jsonb, error_code = ?, updated_at = clock_timestamp() WHERE id = ?", [$receipt, $code, $action->id]);
        $this->workflow->observeNow($r);
        $this->audit->system('remediations.publish_finished', 'remediation', $r->id, ['job_id' => $jobId, 'error_code' => $code]);
    }

    private function observed(string $jobId, ?string $attemptId, ?string $code): void
    {
        $id = DB::table('remediations')->where('observe_job_id', $jobId)->value('id');
        $r = $id === null ? null : $this->workflow->lock($id);
        if ($r === null || $r->observe_job_id !== $jobId || ! in_array($r->status, ['publishing', 'published'], true)) {
            return;
        }
        $minutes = (int) config('guardian.remediation.observe_minutes');
        if ($code !== null) { // hôte injoignable : l'incertitude reste affichée, et on relira
            DB::update('UPDATE remediations SET observe_job_id = NULL, next_observe_at = clock_timestamp() + make_interval(mins => ?), updated_at = clock_timestamp() WHERE id = ?', [$minutes, $r->id]);

            return;
        }
        $seen = $this->result($attemptId);
        $action = DB::selectOne("SELECT id, error_code, receipt, updated_at > clock_timestamp() - interval '3 minutes' AS recent FROM external_actions WHERE remediation_id = ? AND status IN ('uncertain', 'confirmed') ORDER BY created_at DESC LIMIT 1", [$r->id]);
        $request = $seen->request;
        if ($request === null) {
            $this->notOpen($r, $action, $seen);

            return;
        }
        $expected = json_decode($action->receipt ?? 'null')->commit ?? null;
        if ($r->status === 'publishing' && $expected === null) {
            // Une demande existe, mais aucun reçu ne dit qu'elle porte le contenu approuvé. Publier de nouveau le confirmera sans rien réécrire.
            DB::update("UPDATE external_actions SET status = 'not_written', updated_at = clock_timestamp() WHERE id = ?", [$action?->id]);
            DB::update('UPDATE remediations SET observe_job_id = NULL, next_observe_at = NULL, branch = ?, branch_commit = ?, request_number = ?, request_state = ?, updated_at = clock_timestamp() WHERE id = ?', [$seen->branch, $seen->branch_commit, $request->number, $request->state, $r->id]);
            $this->status($r, 'approved', $action?->error_code === 'BRANCH_CONFLICT' ? 'branch_conflict' : 'publication_unconfirmed');

            return;
        }
        $commit = $request->commit ?? $seen->branch_commit;
        $status = ['open' => 'published', 'merged' => 'merged', 'closed' => 'closed'][$request->state];
        DB::update("UPDATE remediations SET status = ?, reason = ?, reason_subject = NULL, branch = ?, branch_commit = ?, request_number = ?, request_state = ?, merge_commit = ?, merged_at = ?, observe_job_id = NULL,
            next_observe_at = CASE WHEN ? = 'open' THEN clock_timestamp() + make_interval(mins => ?) END, updated_at = clock_timestamp() WHERE id = ?",
            [$status, $expected !== null && $commit !== null && $commit !== $expected ? 'branch_changed' : null, $seen->branch, $commit, $request->number, $request->state, $request->merge_commit, $request->merged_at, $request->state, $minutes, $r->id]);
        DB::update("UPDATE external_actions SET status = 'confirmed', updated_at = clock_timestamp() WHERE id = ? AND status = 'uncertain'", [$action?->id]);
        if ($status !== $r->status) {
            $this->audit->system("remediations.{$status}", 'remediation', $r->id, ['branch' => $seen->branch, 'commit' => $commit, 'number' => $request->number]);
            if ($status === 'merged') { // le plan doit refléter le code fusionné sans attendre un clic
                $this->rescan($r);
            }
        }
    }

    private function notOpen(object $r, ?object $action, object $seen): void
    {
        if ($r->status === 'published') { // la demande a disparu de l'hôte : elle ne sera pas fusionnée
            DB::update("UPDATE remediations SET status = 'closed', request_state = 'closed', reason = 'request_missing', observe_job_id = NULL, next_observe_at = NULL, updated_at = clock_timestamp() WHERE id = ?", [$r->id]);
            $this->audit->system('remediations.closed', 'remediation', $r->id, ['reason' => 'request_missing']);

            return;
        }
        $written = $seen->branch_commit !== null;
        if ($written && $action !== null && $action->error_code === null && $action->recent) { // l'hôte ouvre la demande un peu après la branche : relire avant de conclure
            DB::update("UPDATE remediations SET observe_job_id = NULL, next_observe_at = clock_timestamp() + interval '20 seconds' WHERE id = ?", [$r->id]);

            return;
        }
        DB::update('UPDATE external_actions SET status = ?, updated_at = clock_timestamp() WHERE id = ?', [$written ? 'confirmed' : 'not_written', $action?->id]);
        DB::update('UPDATE remediations SET observe_job_id = NULL, next_observe_at = NULL, branch = ?, branch_commit = ?, updated_at = clock_timestamp() WHERE id = ?', [$written ? $seen->branch : null, $seen->branch_commit, $r->id]);
        match (true) {
            $action?->error_code === 'REVISION_CHANGED' => $this->stale($r),
            ! $written && $r->reason === 'cancel_requested' => $this->status($r, 'cancelled', 'cancelled_by_user'),
            default => $this->status($r, 'approved', $action?->error_code === null || $written && $action->error_code !== 'BRANCH_CONFLICT' ? 'request_missing' : strtolower($action->error_code)),
        };
    }

    /** La base a bougé : on relance l'analyse du dépôt, sans laquelle une nouvelle révision repartirait du même commit. */
    private function stale(object $r): void
    {
        $this->status($r, 'stale', 'base_changed');
        $this->rescan($r);
    }

    private function rescan(object $r): void
    {
        $ref = DB::table('resources')->where('id', $r->resource_id)->value('default_ref');
        if (DB::table('scans')->where(['application_id' => $r->application_id, 'resource_id' => $r->resource_id, 'requested_ref' => $ref, 'status' => 'pending'])->exists()) {
            return;
        }
        try {
            $this->scans->launch($r->application_id, $r->resource_id, null, 'source-standard-v1');
        } catch (Problem) {
            // Limite d'analyses atteinte : la veille périodique la relancera.
        }
    }

    private function stop(object $r, string $code): void
    {
        match ($code) {
            'CANCELLED' => $this->status($r, 'cancelled', 'cancelled'),
            'REVISION_CHANGED' => $this->stale($r),
            default => $this->status($r, 'blocked', strtolower($code)),
        };
    }

    private function status(object $r, string $status, ?string $reason = null, ?string $subject = null): void
    {
        DB::update('UPDATE remediations SET status = ?, reason = ?, reason_subject = ?, updated_at = clock_timestamp() WHERE id = ?', [$status, $reason, $subject === null ? null : mb_substr($subject, 0, 300), $r->id]);
        $this->audit->system("remediations.{$status}", 'remediation', $r->id, ['revision' => (int) $r->revision, 'reason' => $reason]);
    }

    /** @return array{?object, ?object} correction verrouillée et révision, si la mission est encore celle qu'elles attendent */
    private function current(string $column, string $jobId, string $status): array
    {
        $v = DB::selectOne("SELECT * FROM remediation_revisions WHERE {$column} = ?", [$jobId]);
        $r = $v === null ? null : $this->workflow->lock($v->remediation_id);

        return $r !== null && $r->status === $status && (int) $r->revision === (int) $v->number ? [$r, $v] : [null, null];
    }

    private function result(?string $attemptId): object
    {
        $attempt = DB::selectOne("SELECT result, finished_at FROM job_attempts WHERE id = ? AND status = 'succeeded'", [$attemptId]) ?? throw Problem::notFound();
        $result = json_decode($attempt->result, false, 32, JSON_THROW_ON_ERROR);
        $result->finished_at = $attempt->finished_at;

        return $result;
    }
}
