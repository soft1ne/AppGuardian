<?php

declare(strict_types=1);

namespace App\Http\Controllers;

use App\Domain\Jobs\Job;
use App\Domain\Jobs\JobAttempt;
use App\Domain\Jobs\JobCancellation;
use App\Http\Present;
use App\Infrastructure\Persistence\CursorPage;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class JobController
{
    public function index(Request $request): JsonResponse
    {
        $query = Job::query();
        foreach (['status', 'pool_id'] as $filter) {
            if (is_string($value = $request->query($filter))) {
                $query->where($filter, $value);
            }
        }

        return CursorPage::respond($request, $query, Present::job(...));
    }

    public function show(Request $request): JsonResponse
    {
        $job = Job::query()->findOrFail($request->route('job'));
        $attempts = JobAttempt::query()->where('job_id', $job->id)
            ->join('agents', fn ($j) => $j->on('agents.organization_id', 'job_attempts.organization_id')->on('agents.id', 'job_attempts.agent_id'))
            ->select('job_attempts.*', 'agents.name as agent_name')->orderByDesc('generation')->get();

        return new JsonResponse(['data' => Present::job($job) + ['attempts' => $attempts->map(Present::attempt(...))]]);
    }

    public function cancel(Request $request, JobCancellation $cancellation): JsonResponse
    {
        $id = (string) $request->route('job');
        $done = $cancellation->request($id, $request->attributes->get('contract.body')->reason);

        return new JsonResponse(['data' => Present::job(Job::query()->findOrFail($id))], $done ? 200 : 202);
    }
}
