<?php

declare(strict_types=1);

namespace Tests\Feature;

use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Support\SignedBundle;
use Tests\Support\World;
use Tests\TestCase;

/** ADR-033 : un catalogue n'est actif que signé par une clé de l'installation, complet, valable et plus récent. */
final class BundleImportTest extends TestCase
{
    /** @param array<string, string>|null $keys */
    private function import(string $archive, SignedBundle $bundle, ?array $keys = null, bool $asMigrator = true): int
    {
        $path = tempnam(sys_get_temp_dir(), 'bundle');
        $trust = tempnam(sys_get_temp_dir(), 'keys');
        file_put_contents($path, $archive);
        file_put_contents($trust, json_encode($keys ?? ['synthetic-key' => base64_encode($bundle->public)]));
        $run = fn () => Artisan::call('guardian:bundle:import', ['archive' => $path, '--keys' => $trust]);

        return $asMigrator ? $this->asMigrator($run) : $run();
    }

    private static function active(): ?string
    {
        return World::root()->selectOne('SELECT bundle_id FROM bundles WHERE active')->bundle_id ?? null;
    }

    protected function setUp(): void
    {
        parent::setUp();
        World::root()->statement('TRUNCATE bundles CASCADE');
    }

    public function test_valid_bundle_is_activated_replayed_and_superseded(): void
    {
        $one = new SignedBundle(1);
        $archive = $one->archive();
        self::assertSame(0, $this->import($archive, $one), Artisan::output());
        self::assertSame(0, $this->import($archive, $one), 'rejeu sans effet');
        self::assertSame('synthetic-1', self::active());
        $two = new SignedBundle(2);
        self::assertSame(0, $this->import($two->archive(), $two));
        self::assertSame('synthetic-2', self::active());
        self::assertSame(1, $this->import($archive, $one), 'retour arrière refusé');
        $same = new SignedBundle(2);
        $same->manifest['bundle_id'] = 'autre';
        self::assertSame(1, $this->import($same->archive(), $same), 'même séquence, autre contenu');
        self::assertSame('synthetic-2', self::active());
    }

    /** @return array<string, array{\Closure(SignedBundle): string, string}> */
    public static function refusals(): array
    {
        $with = fn (string $field, mixed $value) => function (SignedBundle $b) use ($field, $value): string {
            $b->manifest[$field] = $value;

            return $b->archive();
        };

        return [
            'manifeste altéré' => [fn (SignedBundle $b) => $b->archive(tamper: fn (string $raw) => str_replace('"sequence":1', '"sequence":9', $raw)), 'SIGNATURE_INVALID'],
            'signature d\'une autre clé' => [fn (SignedBundle $b) => $b->archive(signature: str_repeat('x', 64)), 'SIGNATURE_INVALID'],
            'signature tronquée' => [fn (SignedBundle $b) => $b->archive(signature: 'x'), 'SIGNATURE_INVALID'],
            'clé inconnue' => [$with('signing_key_id', 'inconnue'), 'UNKNOWN_KEY'],
            'expiré' => [$with('expires_at', '2026-01-01T00:00:00Z'), 'EXPIRED'],
            'émis dans le futur' => [$with('issued_at', '2099-01-01T00:00:00Z'), 'ISSUED_IN_FUTURE'],
            'protocole incompatible' => [$with('compatibility', ['agent_protocol' => [9], 'scanner_versions' => ['trivy' => ['0.77.0']]]), 'INCOMPATIBLE'],
            'champ inconnu' => [$with('commande', 'x'), 'MANIFEST_INVALID'],
            'fichier en trop' => [fn (SignedBundle $b) => $b->archive(['payload/x' => 'x']), 'UNEXPECTED_ENTRY'],
            'contenu altéré' => [fn (SignedBundle $b) => str_replace('Node.js', 'Mode.js', $b->archive()), 'CONTENT_MISMATCH'],
            'archive tronquée' => [fn (SignedBundle $b) => substr($b->archive(), 0, 2000), 'ARCHIVE_TRUNCATED'],
            'lien symbolique' => [fn (SignedBundle $b) => SignedBundle::entry('manifest.json', '', '2').$b->archive(), 'UNEXPECTED_ENTRY'],
            'pas une archive' => [fn () => str_repeat('x', 4096), 'ARCHIVE_INVALID'],
            'catalogue absent' => [function (SignedBundle $b): string {
                $b->files = ['payload/autre' => 'x'];

                return $b->archive();
            }, 'CATALOGUE_MISSING'],
            'catalogue non conforme' => [function (SignedBundle $b): string {
                $b->files['payload/catalog/eol.json'] = '{"schema_version":1}';

                return $b->archive();
            }, 'CATALOGUE_INVALID'],
        ];
    }

    /** @param \Closure(SignedBundle): string $build */
    #[DataProvider('refusals')]
    public function test_any_doubt_keeps_the_active_catalogue(\Closure $build, string $code): void
    {
        $pair = sodium_crypto_sign_keypair();
        $current = new SignedBundle(1, pair: $pair);
        $current->manifest['bundle_id'] = 'actif';
        $this->import($current->archive(), $current);
        $bad = new SignedBundle(1, pair: $pair);
        self::assertSame(1, $this->import($build($bad), $bad));
        self::assertStringContainsString($code, Artisan::output());
        self::assertSame('actif', self::active());
    }

    public function test_the_application_role_can_neither_import_nor_write(): void
    {
        $bundle = new SignedBundle;
        self::assertSame(1, $this->import($bundle->archive(), $bundle, asMigrator: false));
        self::assertSame(1, $this->import($bundle->archive(), $bundle, keys: []), 'aucune clé approuvée');
        self::assertSame(1, $this->import($bundle->archive(), $bundle, keys: ['synthetic-key' => 'pas une clé']));
        self::assertNull(self::active());
        foreach (["INSERT INTO bundles (bundle_id) VALUES ('x')", 'UPDATE bundles SET active = true', 'DELETE FROM bundles', 'TRUNCATE bundles'] as $sql) {
            try {
                DB::statement($sql);
                self::fail("accepté : {$sql}");
            } catch (QueryException $e) {
                self::assertStringContainsString('permission denied', $e->getMessage());
            }
        }
    }
}
