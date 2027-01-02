<?php

declare(strict_types=1);

namespace App\Domain\Remediation;

use App\Domain\Audit\Audit;
use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Règles de correction d'une organisation et exceptions (ADR-037). Une version publiée ne change jamais.
 *
 * @phpstan-type Rules array{allow_major: bool, max_introduced_severity: string, allow_install_scripts: bool, second_person: string, approval_hours: int}
 */
final class Policy
{
    /** Version 0 : aucune politique publiée, règles prudentes du produit. */
    public const array DEFAULT = ['allow_major' => true, 'max_introduced_severity' => 'none', 'allow_install_scripts' => false, 'second_person' => 'risky', 'approval_hours' => 72];

    public function __construct(private readonly TenantContext $context, private readonly Audit $audit) {}

    /** @return array{version: int, rules: Rules, created_at: ?string, author: ?string} */
    public function current(): array
    {
        $row = DB::selectOne('SELECT p.version, p.rules, p.created_at, u.email FROM remediation_policies p LEFT JOIN users u ON u.id = p.user_id ORDER BY p.version DESC LIMIT 1');

        return $row === null ? ['version' => 0, 'rules' => self::DEFAULT, 'created_at' => null, 'author' => null]
            : ['version' => (int) $row->version, 'rules' => self::rules(json_decode($row->rules, true)), 'created_at' => $row->created_at, 'author' => $row->email];
    }

    public function publish(int $expected, object $rules): void
    {
        DB::select("SELECT pg_advisory_xact_lock(hashtextextended('remediation-policy:' || ?, 0))", [$this->context->id()]);
        if ($this->current()['version'] !== $expected) {
            throw new Problem(412, 'VERSION_CONFLICT', 'La politique a été modifiée entre-temps');
        }
        DB::insert('INSERT INTO remediation_policies (id, organization_id, version, rules, user_id) VALUES (?, ?, ?, ?::jsonb, ?)',
            [$id = (string) Str::uuid7(), $this->context->id(), $expected + 1, json_encode($rules, JSON_THROW_ON_ERROR), Auth::id()]);
        $this->audit->user('remediation_policy.published', 'remediation_policy', $id, ['version' => $expected + 1] + array_map(fn ($v) => $v, (array) $rules));
    }

    public function request(object $body): PolicyException
    {
        $exception = PolicyException::create([
            'rule' => $body->rule, 'ecosystem' => $body->ecosystem, 'package' => $body->package, 'version' => $body->version, 'reason' => $body->reason,
            'requested_by' => Auth::id(), 'expires_at' => DB::raw('clock_timestamp() + make_interval(days => '.(int) $body->expires_in_days.')'),
        ]);
        $this->audit->user('policy_exceptions.requested', 'policy_exception', $exception->id, ['rule' => $body->rule, 'package' => $body->package, 'version' => $body->version]);

        return $exception;
    }

    public function decide(string $id, string $decision, ?string $comment): void
    {
        $row = DB::selectOne('SELECT id, status, requested_by, expires_at <= clock_timestamp() AS expired FROM policy_exceptions WHERE id = ? FOR UPDATE', [$id]) ?? throw Problem::notFound();
        if ($row->status !== ($decision === 'revoked' ? 'approved' : 'requested') || ($row->expired && $decision === 'approved')) {
            throw Problem::conflict('INVALID_STATE', 'Cette demande n\'attend plus cette décision');
        }
        if ($decision === 'revoked') {
            DB::update("UPDATE policy_exceptions SET status = 'revoked', revoked_by = ?, updated_at = clock_timestamp() WHERE id = ?", [Auth::id(), $id]);
        } elseif ($row->requested_by === Auth::id()) {
            throw Problem::conflict('SECOND_PERSON_REQUIRED', 'Une autre personne doit décider', 'Personne ne peut s\'accorder une exception.');
        } else {
            DB::update('UPDATE policy_exceptions SET status = ?, decided_by = ?, decided_at = clock_timestamp(), comment = ?, updated_at = clock_timestamp() WHERE id = ?', [$decision, Auth::id(), $comment, $id]);
        }
        $this->audit->user("policy_exceptions.{$decision}", 'policy_exception', $id);
    }

    /** @return list<object{id: string, rule: string, package: string, version: string}> exceptions en vigueur maintenant */
    public function exceptions(string $ecosystem): array
    {
        return DB::select("SELECT id, rule, package, ltrim(version, 'v') AS version FROM policy_exceptions WHERE ecosystem = ? AND status = 'approved' AND expires_at > clock_timestamp()", [$ecosystem]);
    }

    /** @param list<string> $ids */
    public function stillValid(array $ids): bool
    {
        return $ids === [] || DB::table('policy_exceptions')->whereIn('id', $ids)->where('status', 'approved')->where('expires_at', '>', DB::raw('clock_timestamp()'))->count() === count($ids);
    }

    /**
     * @param  array<string, mixed>  $r
     * @return Rules
     */
    private static function rules(array $r): array
    {
        return ['allow_major' => $r['allow_major'], 'max_introduced_severity' => $r['max_introduced_severity'], 'allow_install_scripts' => $r['allow_install_scripts'], 'second_person' => $r['second_person'], 'approval_hours' => $r['approval_hours']];
    }
}
