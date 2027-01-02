<?php

declare(strict_types=1);

namespace App\Http;

use App\Domain\Remediation\Policy;
use App\Domain\Remediation\PolicyException;

/**
 * Représentations publiques des corrections, champ par champ.
 *
 * @phpstan-import-type Rules from Policy
 */
final class PresentRemediation
{
    /** @return array<string, mixed> */
    public static function summary(object $r): array
    {
        return [
            'id' => $r->id, 'application_id' => $r->application_id, 'action_id' => $r->action_id, 'resource_id' => $r->resource_id, 'repository' => $r->repository, 'ecosystem' => $r->ecosystem, 'package' => $r->package,
            'from' => json_decode($r->from_versions), 'to' => $r->to_version, 'major' => $r->major, 'status' => $r->status, 'reason' => $r->reason, 'reason_subject' => $r->reason_subject, 'revision' => (int) $r->revision,
            'review_url' => self::url($r), 'created_at' => Present::time($r->created_at), 'updated_at' => Present::time($r->updated_at),
        ];
    }

    /**
     * @param  object  $v  révision courante
     * @param  list<object>  $history
     * @param  array{obstacles: list<string>, uncertain: bool, deployment: string, patch: bool, actions: list<string>}  $state
     * @return array<string, mixed>
     */
    public static function detail(object $r, object $v, ?object $approval, array $history, array $state): array
    {
        $provenance = json_decode($r->provenance);
        $analysis = json_decode($v->analysis ?? 'null');

        return self::summary($r) + [
            'application_name' => $r->application_name,
            'provenance' => ['first_seen_at' => Present::time($provenance->first_seen_at), 'knowledge_updated_at' => Present::time($provenance->knowledge_updated_at)] + (array) $provenance,
            'base_commit' => $v->base_commit, 'target_ref' => $v->target_ref, 'verdict' => $v->verdict,
            // Le fonctionnement n'est pas vérifié, à aucun stade : c'est dit même avant le verdict.
            'checks' => json_decode($v->checks ?? '[{"code":"functional","state":"not_performed","details":[]}]'),
            'changes' => json_decode($v->changes ?? 'null'), 'files' => array_column(json_decode($v->files ?? '[]'), 'path'), 'vulnerabilities' => json_decode($v->vulnerabilities ?? 'null'),
            'analysis' => $analysis === null ? null : [
                'state' => $analysis->state, 'scanner_version' => $analysis->scanner_version, 'knowledge_bundle_id' => $analysis->knowledge->bundle_id ?? null, 'knowledge_updated_at' => Present::time($analysis->knowledge->updated_at ?? null),
            ],
            'context_digest' => $v->context_digest, 'content_digest' => $v->content_digest, 'patch_available' => $state['patch'], 'risks' => json_decode($v->risks ?? '[]'),
            'policy_version' => $v->verdict === null ? null : (int) $v->policy_version, 'regression_risk' => 'not_evaluated',
            'approval' => $approval === null ? null : [
                'decision' => $approval->decision, 'by' => $approval->email, 'role' => $approval->role, 'comment' => $approval->comment, 'at' => Present::time($approval->created_at), 'expires_at' => Present::time($approval->expires_at), 'valid' => $approval->valid,
            ],
            'publication' => [
                'possible' => $state['obstacles'] === [], 'obstacles' => $state['obstacles'], 'branch' => $r->branch, 'commit' => $r->branch_commit, 'number' => $r->request_number, 'state' => $r->request_state, 'uncertain' => $state['uncertain'],
            ],
            'deployment' => $state['deployment'],
            'history' => array_map(fn (object $h) => ['revision' => (int) $h->number, 'verdict' => $h->verdict, 'base_commit' => $h->base_commit, 'created_at' => Present::time($h->created_at)], $history),
            'allowed_actions' => $state['actions'],
        ];
    }

    /**
     * @param  array{version: int, rules: Rules, created_at: ?string, author: ?string}  $p
     * @return array<string, mixed>
     */
    public static function policy(array $p): array
    {
        return ['created_at' => Present::time($p['created_at'])] + $p;
    }

    /** @return array<string, mixed> */
    public static function setting(object $s): array
    {
        return [
            'resource_id' => $s->resource_id, 'repository' => $s->display_name, 'mode' => $s->mode, 'opening_effect' => $s->opening_effect, 'pool_id' => $s->pool_id, 'publishers_ready' => $s->publishers_ready,
            'unprotected_target_accepted_at' => Present::time($s->unprotected_accepted_at), 'unprotected_target_accepted_by' => $s->unprotected_accepted_by,
        ];
    }

    /** @return array<string, mixed> */
    public static function exception(PolicyException $e): array
    {
        $out = [];
        foreach (['id', 'rule', 'ecosystem', 'package', 'version', 'reason', 'status', 'requested_by', 'decided_by'] as $field) {
            $out[$field] = $e->getAttribute($field);
        }
        foreach (['decided_at', 'expires_at', 'created_at'] as $field) {
            $out[$field] = Present::time($e->getAttribute($field));
        }

        return $out;
    }

    /**
     * @param  array{stopped: bool, scope: ?string, reason: ?string, changed_by: ?string, changed_at: ?string}  $c
     * @return array<string, mixed>
     */
    public static function control(array $c): array
    {
        return ['changed_at' => Present::time($c['changed_at'])] + $c;
    }

    /** Adresse de la demande chez l'hôte. Composée ici, jamais reçue de l'agent. */
    private static function url(object $r): ?string
    {
        return $r->request_number === null || preg_match('#^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+$#D', $r->repository) !== 1 ? null
            : $r->base_url.'/'.$r->repository.($r->connection_type === 'github' ? '/pull/' : '/-/merge_requests/').$r->request_number;
    }
}
