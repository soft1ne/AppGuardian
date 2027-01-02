<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use App\Domain\Evaluation\EvaluationIngestion;
use Illuminate\Support\Facades\DB;

/** Effets métier d'une fin de mission. Exécutés dans la transaction de l'événement outbox. */
final class JobEvents
{
    public function __construct(private readonly ScanIngestion $scans, private readonly ConnectionRegistry $connections, private readonly EvaluationIngestion $evaluations) {}

    /**
     * @param  array<string, string>  $payload
     * @return bool faux si l'effet doit être représenté plus tard
     */
    public function apply(string $event, array $payload): bool
    {
        $type = DB::table('jobs')->where('id', $payload['job_id'])->value('type');
        $succeeded = $event === 'job.succeeded';
        if ($type === 'repository.scan' && $succeeded) {
            return $this->scans->ingest($payload['job_id'], $payload['attempt_id']);
        }
        if ($type === 'sbom.rescan' && $succeeded) {
            return $this->evaluations->ingest($payload['job_id'], $payload['attempt_id']);
        }
        $code = $succeeded ? null : $this->errorCode($event, $payload);
        match ($type) {
            'repository.scan' => $this->scans->abandon($payload['job_id'], 'aborted', (string) $code),
            'sbom.rescan' => $this->evaluations->abandon($payload['job_id'], 'aborted', (string) $code),
            'connection.verify' => $this->connections->verified($payload['job_id'], $code),
            default => null,
        };

        return true;
    }

    /**
     * Échec technique de l'effet. L'analyse n'est abandonnée qu'après plusieurs essais : une panne passagère ne perd pas de résultat.
     *
     * @param  array<string, string>  $payload
     */
    public function failed(array $payload): void
    {
        if ($this->evaluations->failed($payload['job_id'] ?? '00000000-0000-0000-0000-000000000000')) {
            return;
        }
        $failures = DB::selectOne("UPDATE scans SET ingestion_failures = ingestion_failures + 1, updated_at = clock_timestamp() WHERE job_id = ? AND status = 'pending' RETURNING ingestion_failures AS n", [$payload['job_id'] ?? null])->n ?? 0;
        if ($failures >= (int) config('guardian.inventory.max_failures')) {
            $this->scans->abandon($payload['job_id'], 'failed', 'INGESTION_FAILED');
        }
    }

    /** @param array<string, string> $payload */
    private function errorCode(string $event, array $payload): string
    {
        return $event === 'job.cancelled' ? 'CANCELLED'
            : (string) (DB::table('job_attempts')->where('id', $payload['attempt_id'] ?? null)->value('error_code') ?? 'UNKNOWN');
    }
}
