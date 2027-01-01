<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Agents\AgentIdentity;
use App\Domain\Agents\Enrollment;
use App\Domain\Agents\PollSlots;
use App\Domain\Jobs\ArtifactIntake;
use App\Domain\Jobs\AttemptProtocol;
use App\Domain\Jobs\JobClaimer;
use App\Domain\Jobs\LeaseProof;
use App\Http\Present;
use App\Support\Problem;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Sleep;

/** API machine. N'utilise ni session, ni cache, ni Redis : PostgreSQL suffit au protocole. */
final class AgentProtocolController
{
    public function enroll(Request $request, Enrollment $enrollment): JsonResponse
    {
        $body = $request->attributes->get('contract.body');

        return $this->json($enrollment->enroll($body->enrollment_token, $body->name, $body->protocol_version, $body->version, $body->capabilities), 201);
    }

    public function rotate(Request $request, Enrollment $enrollment): JsonResponse
    {
        return $this->json($enrollment->rotate($this->identity($request)), 201);
    }

    public function heartbeat(Request $request, Enrollment $enrollment): JsonResponse
    {
        $body = $request->attributes->get('contract.body');

        return $this->json($enrollment->heartbeat($this->identity($request), $body->version, $body->capabilities, $body->capacity));
    }

    public function claim(Request $request, JobClaimer $claimer, PollSlots $slots): JsonResponse|Response
    {
        $body = $request->attributes->get('contract.body');
        $deadline = hrtime(true) + ($body->wait_seconds ?? 25) * 1_000_000_000;
        $interval = (int) config('guardian.jobs.poll_interval_ms');
        // Une transaction courte par essai : aucune ne reste ouverte pendant l'attente.
        $try = fn (): ?array => $claimer->claim($this->identity($request), $body->job_types, $body->capabilities, $body->supported_schema_versions);
        $envelope = $try();
        if ($envelope === null && hrtime(true) < $deadline) {
            // Sans place d'attente libre, la réponse est immédiate ; l'agent espace alors ses demandes.
            $slots->hold($this->identity($request), function () use ($try, $deadline, $interval, &$envelope): void {
                while ($envelope === null && hrtime(true) < $deadline) {
                    Sleep::for($interval + random_int(0, intdiv($interval, 4)))->milliseconds();
                    $envelope = $try();
                }
            });
        }

        if ($envelope === null) {
            return new Response(status: 204);
        }
        // La coupure du client n'est connue qu'à l'écriture de la réponse.
        ignore_user_abort(true);
        app()->terminating(function () use ($claimer, $request, $envelope): void {
            if (connection_aborted() === 1) {
                $claimer->undelivered($this->identity($request), $envelope['job_id'], $envelope['attempt_id']);
            }
        });

        return $this->json($envelope);
    }

    public function start(Request $request, AttemptProtocol $protocol): JsonResponse
    {
        return $this->json($protocol->start($this->proof($request)));
    }

    public function heartbeatAttempt(Request $request, AttemptProtocol $protocol): JsonResponse
    {
        $body = $request->attributes->get('contract.body');

        return $this->json($protocol->heartbeat($this->proof($request), $body->phase ?? null, $body->progress ?? null));
    }

    public function complete(Request $request, AttemptProtocol $protocol): JsonResponse
    {
        $body = $request->attributes->get('contract.body');

        return $this->json($protocol->complete($this->proof($request), $body->result, $body->artifact_ids));
    }

    public function fail(Request $request, AttemptProtocol $protocol): JsonResponse
    {
        $body = $request->attributes->get('contract.body');

        return $this->json($protocol->fail($this->proof($request), $body->error_code, $body->retryable, $body->safe_detail ?? null));
    }

    public function artifact(Request $request, ArtifactIntake $intake): JsonResponse
    {
        if ($request->header('Content-Type') !== 'application/octet-stream') {
            throw new Problem(415, 'UNSUPPORTED_MEDIA_TYPE', 'application/octet-stream attendu');
        }
        $header = fn (string $name, string $pattern): string => preg_match($pattern, (string) $request->header($name)) === 1
            ? (string) $request->header($name) : throw Problem::invalid([$name => ['en-tête absent ou invalide']]);
        $sha = $header('X-Content-SHA256', '/^[0-9a-f]{64}$/');
        $size = (int) $header('X-Content-Size', '/^[1-9]\d{0,11}$/');
        $proof = new LeaseProof(
            $this->identity($request), (string) $request->route('job'), (string) $request->route('attempt'),
            (int) $header('X-Lease-Generation', '/^[1-9]\d{0,9}$/'), $header('X-Lease-Token', '/^[A-Za-z0-9_-]{43,128}$/'),
        );
        $stored = $intake->store($proof, (string) $request->route('artifact_key'), $sha, $size, $request->getContent(true));

        return $this->json(['artifact_id' => $stored['artifact_id'], 'sha256' => $stored['sha256'], 'size_bytes' => $stored['size_bytes']], $stored['created'] ? 201 : 200);
    }

    private function proof(Request $request): LeaseProof
    {
        $body = $request->attributes->get('contract.body');

        return new LeaseProof($this->identity($request), (string) $request->route('job'), (string) $request->route('attempt'), $body->generation, $body->lease_token);
    }

    private function identity(Request $request): AgentIdentity
    {
        return $request->attributes->get('agent.identity');
    }

    /** @param array<string, mixed> $data */
    private function json(array $data, int $status = 200): JsonResponse
    {
        foreach ($data as $key => $value) {
            if (is_string($value) && (str_ends_with($key, '_at') || $key === 'server_time')) {
                $data[$key] = Present::time($value);
            }
        }

        return new JsonResponse($data, $status);
    }
}
