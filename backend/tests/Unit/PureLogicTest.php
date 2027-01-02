<?php

declare(strict_types=1);

namespace Tests\Unit;

use App\Domain\Identity\Permission;
use App\Domain\Identity\Role;
use App\Domain\Jobs\ErrorPolicy;
use App\Domain\Jobs\JobTypeRegistry;
use App\Domain\Maintenance\Versions;
use App\Infrastructure\Crypto\OpaqueToken;
use App\Infrastructure\Crypto\Redactor;
use App\Infrastructure\Persistence\CanonicalJson;
use App\Support\FormerName;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class PureLogicTest extends TestCase
{
    #[DataProvider('secrets')]
    public function test_redactor_removes_secrets(string $text, string $secret): void
    {
        self::assertStringNotContainsString($secret, Redactor::clean($text));
    }

    /** @return iterable<array{string, string}> */
    public static function secrets(): iterable
    {
        yield ['clone https://bot:SYNTHpass1@git.example/x failed', 'SYNTHpass1'];
        yield ['Authorization: Bearer SYNTHETICtoken123', 'SYNTHETICtoken123'];
        yield ['password=SYNTHsecret, retry', 'SYNTHsecret'];
        yield ['{"api_key": "SYNTHsecret"}', 'SYNTHsecret'];
        yield ['token glpat-'.'SYNTHETIC0000000000', 'SYNTHETIC0000000000'];
        yield ['using lse_SYNTHETIC_lease_token', 'SYNTHETIC_lease_token'];
    }

    public function test_redactor_bounds_and_strips_control_characters(): void
    {
        self::assertSame('a b', Redactor::clean("a\n\x1b\x00b"));
        self::assertSame(500, mb_strlen(Redactor::clean(str_repeat('é', 900))));
        self::assertSame('délai dépassé', Redactor::clean('délai dépassé'));
    }

    public function test_canonical_json_is_order_independent_but_type_sensitive(): void
    {
        self::assertSame(CanonicalJson::encode(json_decode('{"b":1,"a":{"d":[],"c":{}}}')), CanonicalJson::encode(json_decode('{"a":{"c":{},"d":[]},"b":1}')));
        self::assertNotSame(CanonicalJson::encode(json_decode('{"a":[]}')), CanonicalJson::encode(json_decode('{"a":{}}')));
        self::assertNotSame(CanonicalJson::encode([1, 2]), CanonicalJson::encode([2, 1]));
        self::assertNotSame(CanonicalJson::encode(1), CanonicalJson::encode('1'));
    }

    public function test_tokens_have_256_bits_and_are_stored_hashed(): void
    {
        $a = OpaqueToken::generate('agt');
        self::assertMatchesRegularExpression('/^agt_[A-Za-z0-9_-]{43}$/', $a->plain);
        self::assertSame($a->hash, OpaqueToken::hash($a->plain));
        self::assertStringNotContainsString(substr($a->plain, 4), $a->hash);
    }

    /** Changer le préfixe de l'empreinte rendrait invalides tous les jetons déjà distribués (ADR-045). */
    public function test_token_hashes_of_existing_installations_are_unchanged(): void
    {
        self::assertSame('922666d57824a64b7ced061fc9a9a7c5ff6299f0ea4a71fc0641953968d65a4a', OpaqueToken::hash('agt_SYNTHETIC'));
    }

    public function test_settings_and_commands_written_under_the_former_name_still_work(): void
    {
        $_SERVER['GUARDIAN_SYNTHETIC_DAYS'] = '90';
        $_SERVER['GUARDIAN_SYNTHETIC_BOTH'] = 'ancien';
        $_SERVER['PERENIQ_SYNTHETIC_BOTH'] = 'actuel';
        try {
            FormerName::environment();
            self::assertSame('90', $_SERVER['PERENIQ_SYNTHETIC_DAYS']);
            self::assertSame('actuel', $_SERVER['PERENIQ_SYNTHETIC_BOTH']);
        } finally {
            unset($_SERVER['GUARDIAN_SYNTHETIC_DAYS'], $_SERVER['GUARDIAN_SYNTHETIC_BOTH'], $_SERVER['PERENIQ_SYNTHETIC_BOTH'], $_SERVER['PERENIQ_SYNTHETIC_DAYS'], $_ENV['PERENIQ_SYNTHETIC_DAYS']);
        }
        self::assertSame(['artisan', 'pereniq:migrate'], FormerName::command(['artisan', 'pereniq:migrate']));
        self::assertSame(['artisan'], FormerName::command(['artisan']));
    }

    public function test_only_transient_errors_are_retryable(): void
    {
        foreach (['NETWORK_TIMEOUT', 'UPSTREAM_429', 'UPSTREAM_5XX', 'WORKER_LOST', 'TRANSIENT_STORAGE'] as $code) {
            self::assertTrue(ErrorPolicy::isRetryable($code));
        }
        foreach (['AUTH_INVALID', 'TARGET_FORBIDDEN', 'LOCAL_POLICY_DENIED', 'SCHEMA_UNSUPPORTED', 'SCANNER_INCOMPATIBLE', 'LIMIT_EXCEEDED', 'INVALID_INPUT', 'KNOWLEDGE_MISSING', 'CANCELLED', 'INCONNU'] as $code) {
            self::assertFalse(ErrorPolicy::isRetryable($code));
        }
    }

    public function test_development_job_type_requires_both_environment_and_flag(): void
    {
        self::assertNotNull((new JobTypeRegistry('local', true))->get('diagnostic.ping'));
        foreach ([['production', true], ['staging', true], ['local', false], ['production', false]] as [$env, $flag]) {
            $registry = new JobTypeRegistry($env, $flag);
            self::assertNull($registry->get('diagnostic.ping'), "{$env}");
            self::assertFalse($registry->isAssignable('diagnostic.ping'));
            self::assertTrue($registry->isAssignable('repository.scan'));
        }
    }

    public function test_claimable_types_require_every_condition(): void
    {
        $r = new JobTypeRegistry('testing', true);
        $t = ['diagnostic.ping'];
        $c = ['diagnostic.ping.v1'];
        self::assertSame($t, $r->claimable($t, $t, $c, [1]));
        self::assertSame([], $r->claimable([], $t, $c, [1]));
        self::assertSame([], $r->claimable($t, [], $c, [1]));
        self::assertSame([], $r->claimable($t, $t, [], [1]));
        self::assertSame([], $r->claimable($t, $t, $c, [2]));
    }

    public function test_rbac_matrix_of_section_4_4(): void
    {
        $expected = [
            'infrastructure.manage' => 'owner,admin',
            'infrastructure.read' => 'owner,admin,security,maintainer',
            'applications.write' => 'owner,admin,maintainer',
            'applications.read' => 'owner,admin,security,maintainer,viewer',
            'scans.run' => 'owner,admin,security,maintainer',
            'jobs.read' => 'owner,admin,security,maintainer,viewer',
            'findings.read' => 'owner,admin,security,maintainer,viewer',
            'evidence.read' => 'owner,admin,security',
            'audit.read' => 'owner,admin,security',
            'remediations.prepare' => 'owner,admin,security,maintainer',
            'remediations.approve' => 'owner,admin,security',
            'remediations.publish' => 'owner,admin,security,maintainer',
            'remediations.govern' => 'owner,admin,security',
            'exceptions.approve' => 'owner,admin,security',
        ];
        foreach (Permission::cases() as $permission) {
            $allowed = array_filter(Role::cases(), fn (Role $r) => $r->allows($permission));
            self::assertSame($expected[$permission->value], implode(',', array_map(fn (Role $r) => $r->value, $allowed)));
        }
    }

    public function test_target_version_ignores_bounds_already_passed_and_respects_branches(): void
    {
        $to = fn (string $from, string ...$fixes): array => array_slice(array_values(Versions::target([$from], array_map(fn (string $f) => preg_split('/,\s*/', $f), $fixes))), 0, 2);
        // Avis réels de twig/twig : les bornes 2.0.0 et 3.0.0 ferment des plages antérieures.
        self::assertSame(['3.32.1', true], $to('v3.3.7', '3.26.0', '2.0.0, 3.0.0, 3.26.0', '3.11.1, 3.14.0, 1.44.8, 2.16.1', '2.0.0, 3.0.0, 3.32.1', '3.31.0, 2.0.0, 3.0.0'));
        self::assertSame(['4.1.10', true], $to('4.1.3', '4.2.5, 4.1.10, 3.2.20'));
        self::assertSame(['4.2.5', true], $to('4.1.3', '4.2.5, 4.1.10', '4.2.0'));
        self::assertSame(['8.0.1', true], $to('7.5.0', '7.15.2, 8.0.1', '8.0.0'));
        self::assertSame(['0.2.4', true], $to('0.0.8', '1.2.6, 0.2.4'));
        self::assertSame([null, false], $to('3.3.7', '2.0.0, 3.0.0'));
    }

    public function test_target_version_reads_a_simple_lower_bound_and_never_guesses_a_range(): void
    {
        $target = fn (array ...$fixes): array => Versions::target(['4.17.15'], $fixes);
        self::assertSame(['to' => '4.18.0', 'complete' => true, 'major' => false], $target(['4.18.0'], ['>=4.17.19']));
        self::assertSame(['to' => '4.17.19', 'complete' => true, 'major' => false], $target(['>= 4.17.19']));
        foreach ([['>=4.17.19 <5.0.0'], ['>4.17.19'], ['>=4.17.19 || >=5.0.1'], ['^4.17.19'], ['>=']] as $unreadable) {
            self::assertSame(['to' => '4.18.0', 'complete' => false, 'major' => false], $target(['4.18.0'], $unreadable));
        }
    }
}
