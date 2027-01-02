<?php

declare(strict_types=1);

namespace App\Domain\Remediation;

use App\Domain\Audit\Audit;
use App\Domain\Entitlements\EntitlementGate;
use App\Domain\Entitlements\Feature;
use App\Domain\Identity\Permission;
use App\Domain\Identity\Role;
use App\Domain\Inventory\ConnectionRegistry;
use App\Domain\Jobs\JobCancellation;
use App\Domain\Jobs\JobFactory;
use App\Domain\Maintenance\Versions;
use App\Domain\Tenancy\TenantContext;
use App\Support\Problem;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Actes d'une personne sur une correction : préparer, refaire, décider, publier, annuler (ADR-037). Chacun est distinct, et aucun n'en entraîne un autre.
 * Ordre des verrous : arrêt d'urgence, correction, mission.
 */
final class Workflow
{
    public const array CANCELLABLE = ['preparing', 'verifying', 'verified', 'approved', 'publishing'];

    public const array REVISABLE = ['verified', 'approved', 'blocked', 'stale', 'rejected', 'closed', 'cancelled'];

    public function __construct(
        private readonly TenantContext $context,
        private readonly Control $control,
        private readonly Policy $policy,
        private readonly Publication $publication,
        private readonly JobFactory $jobs,
        private readonly JobCancellation $cancellation,
        private readonly EntitlementGate $entitlements,
        private readonly Audit $audit,
    ) {}

    public function prepare(string $actionId, string $resourceId): string
    {
        $this->entitlements->require(Feature::Remediation);
        $this->control->assertRunning();
        $action = DB::selectOne('SELECT * FROM maintenance_actions WHERE id = ?', [$actionId]) ?? throw Problem::notFound();
        $source = array_find(Sources::of($action), fn (object $s) => $s->resource_id === $resourceId)
            ?? throw Problem::conflict('NOT_CORRECTABLE', 'Ce problème ne peut pas être corrigé automatiquement dans ce dépôt');
        $target = json_decode($action->target);
        [$target->to, $target->major] = $this->beyondKnownFaults($action->application_id, $target->ecosystem, $target->name, json_decode($source->versions), $target->to, $target->major);
        $this->assertMajor($target->major);
        $id = (string) Str::uuid7();
        try {
            DB::insert(
                "INSERT INTO remediations (id, organization_id, application_id, action_id, resource_id, ecosystem, package, from_versions, provenance, to_version, major, status, created_by)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?, 'preparing', ?)",
                [$id, $this->context->id(), $action->application_id, $actionId, $resourceId, $target->ecosystem, $target->name, $source->versions, json_encode([
                    'vulnerabilities' => json_decode($source->vulnerabilities), 'rules' => json_decode($action->rules), 'severity' => $action->severity, 'commit' => $source->commit, 'first_seen_at' => $source->first_seen_at,
                    'knowledge_bundle_id' => $source->bundle_id, 'knowledge_updated_at' => $source->knowledge_at,
                ], JSON_THROW_ON_ERROR), $target->to, $target->major === null ? null : ($target->major ? 'true' : 'false'), Auth::id()],
            );
        } catch (UniqueConstraintViolationException) {
            throw self::active();
        }
        $this->start($id, 1, $source, $target->ecosystem, $target->name, json_decode($source->versions), $target->to);
        $this->audit->user('remediations.prepared', 'remediation', $id, ['action_id' => $actionId, 'resource_id' => $resourceId, 'package' => $target->name, 'to' => $target->to]);

        return $id;
    }

    /** Nouvelle révision sur la dernière version analysée du dépôt. La précédente reste, intacte. */
    public function revise(string $id): void
    {
        $this->entitlements->require(Feature::Remediation);
        $this->control->assertRunning();
        $r = $this->lock($id);
        if (! in_array($r->status, self::REVISABLE, true)) {
            throw Problem::conflict('INVALID_STATE', 'Cette correction ne peut pas être refaite maintenant');
        }
        $source = Sources::find($r->application_id, $r->ecosystem, $r->package, $r->resource_id)[0] ?? throw Problem::conflict('NOT_CORRECTABLE', 'Le problème n\'est plus constaté dans ce dépôt');
        if ($r->status === 'stale' && $source->commit === $this->revision($r)->base_commit) {
            throw Problem::conflict('SCAN_PENDING', 'Le dépôt a changé et sa nouvelle analyse n\'est pas terminée', 'Réessayez dans quelques minutes.');
        }
        // La version visée suit le plan d'aujourd'hui : une faille publiée depuis peut demander une version plus haute.
        $target = json_decode(DB::table('maintenance_actions')->where('application_id', $r->application_id)->where('action_key', "package:{$r->ecosystem}:{$r->package}")->where('status', 'open')->value('target') ?? 'null');
        $to = $target->to ?? $r->to_version;
        $major = $target === null ? $r->major : $target->major;
        [$to, $major] = $this->beyondKnownFaults($r->application_id, $r->ecosystem, $r->package, json_decode($source->versions), $to, $major);
        $this->assertMajor($major);
        try {
            DB::update("UPDATE remediations SET status = 'preparing', reason = NULL, reason_subject = NULL, revision = revision + 1, to_version = ?, major = ?, branch = NULL, branch_commit = NULL, request_number = NULL, request_state = NULL,
                merge_commit = NULL, merged_at = NULL, next_observe_at = NULL, updated_at = clock_timestamp() WHERE id = ?", [$to, $major === null ? null : ($major ? 'true' : 'false'), $id]);
        } catch (UniqueConstraintViolationException) {
            throw self::active();
        }
        $this->start($id, $r->revision + 1, $source, $r->ecosystem, $r->package, json_decode($source->versions), $to);
        $this->audit->user('remediations.revised', 'remediation', $id, ['revision' => $r->revision + 1]);
    }

    /**
     * Le plan ne connaît que les failles des versions utilisées. Si une vérification a montré que la version visée en apporte une autre,
     * viser la version qui corrige aussi celle-là, sauf dérogation accordée pour la version visée.
     *
     * @param  list<string>  $from
     * @return array{string, ?bool}
     */
    private function beyondKnownFaults(string $applicationId, string $ecosystem, string $package, array $from, string $to, ?bool $major): array
    {
        $rows = DB::select("SELECT DISTINCT x->>'version' AS version, x->>'id' AS id, x->'fixed_versions' AS fixes FROM remediations r JOIN remediation_revisions v ON v.organization_id = r.organization_id AND v.remediation_id = r.id,
            jsonb_array_elements(v.vulnerabilities->'introduced') x WHERE r.application_id = ? AND r.ecosystem = ? AND r.package = ? AND x->>'package' = r.package AND jsonb_exists(x, 'fixed_versions') ORDER BY 1, 2", [$applicationId, $ecosystem, $package]);
        $waived = array_column(array_filter($this->policy->exceptions($ecosystem), fn (object $e) => $e->rule === 'introduced_vulnerability' && $e->package === $package), 'version');
        $start = $to;
        while (! in_array(ltrim($to, 'v'), $waived, true)) {
            $fixes = array_map(fn (object $x) => json_decode($x->fixes), array_values(array_filter($rows, fn (object $x) => ltrim($x->version, 'v') === ltrim($to, 'v'))));
            $next = Versions::target([$to], $fixes)['to']; // toujours plus haute, sinon null
            if ($next === null) {
                break;
            }
            $to = $next;
        }

        return [$to, $to === $start ? $major : array_any($from, fn (string $v) => Versions::major($v) !== Versions::major($to))];
    }

    public function decide(string $id, int $revision, string $digest, string $decision, ?string $comment): void
    {
        $r = $this->lock($id);
        $v = $this->assertSame($r, $revision, $digest);
        $redo = $r->status === 'approved' && ($decision === 'rejected' || $this->approval($r)?->valid !== true);
        if ($r->status !== 'verified' && ! $redo) {
            throw Problem::conflict('INVALID_STATE', 'Cette correction n\'attend pas de décision');
        }
        $policy = $this->policy->current();
        if ($decision === 'approved') {
            $this->assertRulesUnchanged($v, $policy['version']);
            if ($v->created_by === Auth::id() && self::needsSecondPerson($policy['rules']['second_person'], json_decode($v->risks))) {
                throw Problem::conflict('SECOND_PERSON_REQUIRED', 'Une autre personne doit approuver', 'La politique demande une seconde personne pour cette correction.');
            }
        }
        $role = DB::table('memberships')->where('user_id', Auth::id())->value('role');
        DB::insert('INSERT INTO remediation_approvals (id, organization_id, remediation_id, revision, context_digest, decision, user_id, role, comment, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, clock_timestamp() + make_interval(hours => ?))',
            [(string) Str::uuid7(), $this->context->id(), $id, $revision, $digest, $decision, Auth::id(), $role, $comment, $policy['rules']['approval_hours']]);
        DB::update('UPDATE remediations SET status = ?, reason = NULL, reason_subject = NULL, updated_at = clock_timestamp() WHERE id = ?', [$decision, $id]);
        $this->audit->user("remediations.{$decision}", 'remediation', $id, ['revision' => $revision, 'context_digest' => $digest]);
    }

    public function publish(string $id, int $revision, string $digest): void
    {
        $this->entitlements->require(Feature::GitPublication);
        $this->control->assertRunning();
        $r = $this->lock($id);
        $v = $this->assertSame($r, $revision, $digest);
        if ($r->status !== 'approved') {
            throw Problem::conflict('INVALID_STATE', 'Seule une correction approuvée peut être publiée');
        }
        $approval = $this->approval($r);
        if ($approval?->valid !== true || $approval->decision !== 'approved' || ! hash_equals($approval->context_digest, $digest)) {
            throw Problem::conflict('APPROVAL_INVALID', 'L\'approbation ne vaut plus', 'Elle a expiré, ou la personne qui l\'a donnée n\'en a plus le droit.');
        }
        $this->assertRulesUnchanged($v, $this->policy->current()['version']);
        $setting = $this->publication->setting($r->resource_id);
        $obstacles = $this->publication->obstacles($setting, json_decode($v->repository));
        if ($obstacles !== []) {
            throw Problem::conflict('PUBLICATION_NOT_POSSIBLE', 'Publication impossible : téléchargez le correctif', implode(', ', $obstacles));
        }
        $found = json_decode($v->vulnerabilities);
        $changes = json_decode($v->changes);
        $job = $this->jobs->create($setting->pool_id, 'change.publish', (object) ([
            'connection_id' => $v->connection_id, 'locator' => (object) ['project_key' => $v->project_key, 'commit' => $v->base_commit, 'ref' => $v->target_ref],
        ] + self::identity($r) + ['from' => json_decode($r->from_versions)] + $this->changeSet($v) + [
            'context_digest' => $v->context_digest, 'approved_at' => str_replace(' ', 'T', substr($approval->created_at, 0, 19)).'Z',
            'summary' => (object) ['fixed' => count($found->fixed), 'remaining' => count($found->remaining), 'changed' => max(1, count($changes->changed) + count($changes->added) + count($changes->removed))],
        ]), applicationId: $r->application_id, resourceId: $r->resource_id, capability: ConnectionRegistry::capability($v->connection_id));
        DB::insert('INSERT INTO external_actions (id, organization_id, remediation_id, revision, approval_id, context_digest, job_id, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            [(string) Str::uuid7(), $this->context->id(), $id, $revision, $approval->id, $digest, $job, Auth::id()]);
        DB::update("UPDATE remediations SET status = 'publishing', reason = NULL, reason_subject = NULL, updated_at = clock_timestamp() WHERE id = ?", [$id]);
        $this->audit->user('remediations.publish_requested', 'remediation', $id, ['revision' => $revision, 'context_digest' => $digest, 'job_id' => $job]);
    }

    public function cancel(string $id, string $reason): void
    {
        $r = $this->lock($id);
        if (! in_array($r->status, self::CANCELLABLE, true)) {
            throw Problem::conflict('INVALID_STATE', 'Cette correction ne peut plus être annulée');
        }
        $v = $this->revision($r);
        $job = match ($r->status) {
            'preparing' => $v->resolve_job_id, 'verifying' => $v->verify_job_id,
            'publishing' => DB::table('external_actions')->where('remediation_id', $id)->where('status', 'requested')->value('job_id'),
            default => null,
        };
        if ($job !== null) {
            $this->cancellation->request($job, $reason);
        }
        // Une publication interrompue n'est « annulée » qu'une fois l'hôte Git relu : rien ne prouve encore qu'elle n'a rien écrit.
        DB::update('UPDATE remediations SET status = ?, reason = ?, reason_subject = NULL, updated_at = clock_timestamp() WHERE id = ?', $r->status === 'publishing' ? ['publishing', 'cancel_requested', $id] : ['cancelled', 'cancelled_by_user', $id]);
        $this->audit->user('remediations.cancelled', 'remediation', $id, ['reason' => $reason]);
    }

    /** Dernière décision sur la révision courante. Recalculée à chaque lecture : un compte fermé ou un rôle perdu la fait tomber. */
    public function approval(object $r): ?object
    {
        $a = DB::selectOne('SELECT a.*, u.email, a.expires_at > clock_timestamp() AS live, u.status AS user_status, m.role AS current_role FROM remediation_approvals a JOIN users u ON u.id = a.user_id
            LEFT JOIN memberships m ON m.organization_id = a.organization_id AND m.user_id = a.user_id WHERE a.remediation_id = ? AND a.revision = ? ORDER BY a.created_at DESC, a.id DESC LIMIT 1', [$r->id, $r->revision]);
        if ($a !== null) {
            $a->valid = $a->live && $a->user_status === 'active' && (Role::tryFrom((string) $a->current_role)?->allows(Permission::ApproveRemediations) ?? false);
        }

        return $a;
    }

    public function revision(object $r): object
    {
        return DB::selectOne('SELECT * FROM remediation_revisions WHERE remediation_id = ? AND number = ?', [$r->id, $r->revision]) ?? throw Problem::notFound();
    }

    /**
     * Vérification d'une correction préparée. Appelée par l'enregistrement du résultat, jamais par une personne.
     *
     * @return string mission créée
     */
    public function verify(object $r, object $v, string $poolId): string
    {
        return $this->jobs->create($poolId, 'remediation.verify', (object) ([
            'resource_id' => $r->resource_id, 'connection_id' => $v->connection_id, 'locator' => (object) ['project_key' => $v->project_key, 'commit' => $v->base_commit, 'ref' => $v->target_ref],
        ] + self::identity($r) + ['from' => json_decode($r->from_versions)] + $this->changeSet($v) + ['knowledge_bundle_id' => 'installed']),
            "remediation-verify:{$v->id}", applicationId: $r->application_id, resourceId: $r->resource_id, capability: ConnectionRegistry::capability($v->connection_id));
    }

    /** Demande une lecture de l'hôte Git. La correction est verrouillée par l'appelant. */
    public function observeNow(object $r): void
    {
        $v = $this->revision($r);
        try {
            $job = $this->observe($r, $v, DB::table('connections')->where('id', $v->connection_id)->value('pool_id'));
        } catch (Problem) { // pool modifié depuis : l'incertitude reste visible jusqu'à ce que l'observation soit de nouveau permise
            $job = null;
        }
        DB::update('UPDATE remediations SET observe_job_id = ?, next_observe_at = clock_timestamp() + make_interval(mins => ?) WHERE id = ?', [$job, (int) config('guardian.remediation.observe_minutes'), $r->id]);
    }

    private function observe(object $r, object $v, string $poolId): string
    {
        return $this->jobs->create($poolId, 'change.observe', (object) [
            'connection_id' => $v->connection_id, 'locator' => (object) ['project_key' => $v->project_key, 'ref' => $v->target_ref], 'remediation_id' => $r->id, 'revision' => (int) $r->revision, 'package' => $r->package, 'to' => $r->to_version,
        ], applicationId: $r->application_id, resourceId: $r->resource_id, capability: ConnectionRegistry::capability($v->connection_id));
    }

    /** @param list<string> $risks */
    public static function needsSecondPerson(string $rule, array $risks): bool
    {
        return $rule === 'always' || ($rule === 'risky' && $risks !== []);
    }

    public function lock(string $id): object
    {
        return DB::selectOne('SELECT * FROM remediations WHERE id = ? FOR UPDATE', [$id]) ?? throw Problem::notFound();
    }

    /** @param list<string> $from */
    private function start(string $id, int $revision, object $source, string $ecosystem, string $package, array $from, string $to): void
    {
        $this->assertAgent($source->pool_id, $source->connection_id, $ecosystem);
        $policy = $this->policy->current();
        $recent = array_values(array_filter($this->policy->exceptions($ecosystem), fn (object $e) => $e->rule === 'recent_version' && $e->package === $package && $e->version === ltrim($to, 'v')));
        $job = $this->jobs->create($source->pool_id, 'remediation.resolve', (object) [
            'resource_id' => $source->resource_id, 'connection_id' => $source->connection_id, 'locator' => (object) ['project_key' => $source->external_key, 'commit' => $source->commit, 'ref' => $source->default_ref],
            'remediation_id' => $id, 'revision' => $revision, 'ecosystem' => $ecosystem, 'package' => $package, 'from' => $from, 'to' => $to, 'allow_recent' => $recent !== [],
        ], applicationId: DB::table('remediations')->where('id', $id)->value('application_id'), resourceId: $source->resource_id, capability: ConnectionRegistry::capability($source->connection_id));
        DB::insert('INSERT INTO remediation_revisions (id, organization_id, remediation_id, number, connection_id, project_key, target_ref, base_commit, policy_version, exceptions, resolve_job_id, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?)',
            [(string) Str::uuid7(), $this->context->id(), $id, $revision, $source->connection_id, $source->external_key, $source->default_ref, $source->commit, $policy['version'], json_encode(array_column($recent, 'id'), JSON_THROW_ON_ERROR), $job, Auth::id()]);
    }

    /** @return array<string, mixed> */
    private static function identity(object $r): array
    {
        return ['remediation_id' => $r->id, 'revision' => (int) $r->revision, 'ecosystem' => $r->ecosystem, 'package' => $r->package, 'to' => $r->to_version];
    }

    /** @return array<string, mixed> */
    private function changeSet(object $v): array
    {
        $a = DB::selectOne("SELECT id, sha256, size_bytes FROM artifacts WHERE id = ? AND state = 'ready' AND kind = 'change_set'", [$v->change_set_artifact_id]) ?? throw Problem::conflict('CHANGE_SET_EXPIRED', 'Le correctif n\'est plus conservé : refaites la correction');

        return ['change_set_artifact_id' => $a->id, 'change_set_sha256' => $a->sha256, 'change_set_size_bytes' => (int) $a->size_bytes, 'content_digest' => $v->content_digest];
    }

    private function assertSame(object $r, int $revision, string $digest): object
    {
        $v = $this->revision($r);
        if ((int) $r->revision !== $revision || $v->context_digest === null || ! hash_equals($v->context_digest, $digest)) {
            throw Problem::conflict('CORRECTION_CHANGED', 'La correction a changé depuis son affichage', 'Relisez-la avant de décider.');
        }

        return $v;
    }

    private function assertRulesUnchanged(object $v, int $version): void
    {
        if ((int) $v->policy_version !== $version || ! $this->policy->stillValid(json_decode($v->exceptions))) {
            throw Problem::conflict('POLICY_CHANGED', 'Les règles ont changé depuis la vérification', 'Refaites la correction pour qu\'elle soit jugée avec les règles actuelles.');
        }
    }

    /** Sans agent capable d'aller au bout, la demande attendrait sans fin : mieux vaut le dire tout de suite. */
    private function assertAgent(string $poolId, string $connectionId, string $ecosystem): void
    {
        $allowed = DB::selectOne("SELECT allowed_job_types @> '[\"remediation.resolve\", \"remediation.verify\", \"change.observe\"]'::jsonb AS ok FROM agent_pools WHERE id = ?", [$poolId]);
        if (! ($allowed->ok ?? false)) {
            throw Problem::conflict('CORRECTIONS_NOT_ALLOWED', 'Le pool de cette connexion n\'autorise pas les corrections');
        }
        $needed = ["deps.{$ecosystem}.v1", 'deps.verify.v1', 'trivy.fs.v1', 'git.observe.v1', ConnectionRegistry::capability($connectionId)];
        if (! DB::selectOne("SELECT EXISTS (SELECT FROM agents WHERE pool_id = ? AND status = 'active' AND capabilities @> ?::jsonb) AS ok", [$poolId, json_encode($needed, JSON_THROW_ON_ERROR)])->ok) {
            throw Problem::conflict('RESOLVER_MISSING', 'Aucun agent ne sait préparer cette correction', 'Installez le résolveur sur l\'agent de cette connexion.');
        }
    }

    private function assertMajor(?bool $major): void
    {
        if ($major === true && ! $this->policy->current()['rules']['allow_major']) {
            throw Problem::conflict('MAJOR_NOT_ALLOWED', 'La politique interdit les changements de version majeure');
        }
    }

    private static function active(): Problem
    {
        return Problem::conflict('REMEDIATION_ACTIVE', 'Une correction est déjà en cours pour ce paquet et ce dépôt');
    }
}
