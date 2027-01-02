<?php

declare(strict_types=1);

namespace App\Console\Commands;

use App\Domain\Agents\Enrollment;
use App\Domain\Bundles\BundleReader;
use App\Domain\Bundles\BundleRejected;
use Carbon\CarbonImmutable;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;

/** Importe le catalogue de fins de support d'un bundle signé. L'application ne peut pas le faire : elle n'a que la lecture. */
final class ImportBundleCommand extends Command
{
    protected $signature = 'guardian:bundle:import {archive : fichier .tar du bundle} {--keys= : fichier JSON des clés publiques approuvées, {"identifiant": "base64"}}';

    protected $description = 'Vérifie puis active un bundle de connaissances signé, avec le rôle guardian_migrator';

    public function handle(BundleReader $reader): int
    {
        if (DB::selectOne('SELECT current_user AS name')->name !== 'guardian_migrator') {
            $this->error('Cette commande exige le rôle guardian_migrator.');

            return self::FAILURE;
        }
        $keys = $this->keys((string) ($this->option('keys') ?? config('guardian.bundles.keys')));
        $path = (string) $this->argument('archive');
        $archive = is_file($path) ? fopen($path, 'rb') : false;
        if ($keys === [] || $archive === false) {
            $this->error($keys === [] ? 'Aucune clé publique approuvée : fichier absent, vide ou invalide.' : 'Archive illisible.');

            return self::FAILURE;
        }
        try {
            $now = CarbonImmutable::parse(DB::selectOne('SELECT clock_timestamp() AS at')->at);
            $bundle = $reader->read($archive, $keys, $now);
            $state = DB::transaction(fn (): string => $this->activate($bundle));
        } catch (BundleRejected $e) {
            $this->error("Bundle refusé : {$e->getMessage()}. Le catalogue actif est inchangé.");

            return self::FAILURE;
        } finally {
            fclose($archive);
        }
        $this->info("{$state} : {$bundle['manifest']->bundle_id}, séquence {$bundle['manifest']->sequence}, valable jusqu'au {$bundle['manifest']->expires_at}.");

        return self::SUCCESS;
    }

    /** @param array{manifest: object, sha256: string, catalogue: string} $bundle */
    private function activate(array $bundle): string
    {
        $manifest = $bundle['manifest'];
        if (! in_array(Enrollment::PROTOCOL_VERSION, $manifest->compatibility->agent_protocol, true)) {
            throw new BundleRejected('INCOMPATIBLE');
        }
        DB::statement('LOCK TABLE bundles IN SHARE ROW EXCLUSIVE MODE');
        $last = DB::selectOne('SELECT sequence, manifest_sha256, active FROM bundles ORDER BY sequence DESC LIMIT 1');
        if ($last !== null && $last->manifest_sha256 === $bundle['sha256']) {
            return 'Déjà actif';
        }
        if ($last !== null && $manifest->sequence <= (int) $last->sequence) {
            throw new BundleRejected('SEQUENCE_TOO_LOW');
        }
        if (DB::table('bundles')->where('bundle_id', $manifest->bundle_id)->exists()) {
            throw new BundleRejected('BUNDLE_ID_REUSED');
        }
        DB::update('UPDATE bundles SET active = false WHERE active');
        DB::insert(
            'INSERT INTO bundles (bundle_id, sequence, manifest_sha256, signing_key_id, issued_at, expires_at, catalogue, catalogue_updated_at, active) VALUES (?, ?, ?, ?, ?, ?, ?::jsonb, ?, true)',
            [$manifest->bundle_id, $manifest->sequence, $bundle['sha256'], $manifest->signing_key_id, $manifest->issued_at, $manifest->expires_at, $bundle['catalogue'], json_decode($bundle['catalogue'])->updated_at],
        );

        return 'Activé';
    }

    /** @return array<string, string> */
    private function keys(string $path): array
    {
        $raw = is_file($path) ? json_decode((string) file_get_contents($path), true) : null;
        $out = [];
        foreach (is_array($raw) ? $raw : [] as $id => $encoded) {
            $key = is_string($encoded) ? base64_decode($encoded, true) : false;
            if (! is_string($id) || $key === false || strlen($key) !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
                return []; // un fichier douteux n'est pas utilisé à moitié
            }
            $out[$id] = $key;
        }

        return $out;
    }
}
