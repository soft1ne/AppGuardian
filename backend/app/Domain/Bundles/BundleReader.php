<?php

declare(strict_types=1);

namespace App\Domain\Bundles;

use App\Infrastructure\Contracts\Contracts;
use Carbon\CarbonImmutable;
use JsonException;

/**
 * Lecture stricte d'un bundle signé (ADR-033). Archive tar simple : manifest.json, manifest.sig, puis les fichiers dans l'ordre du
 * manifeste. Rien du contenu n'est interprété avant la vérification de la signature ; toute entrée inattendue fait refuser l'ensemble.
 */
final class BundleReader
{
    public const string CATALOGUE = 'payload/catalog/eol.json';

    private const int MAX_MANIFEST = 4 * 1024 * 1024;

    private const int MAX_CATALOGUE = 20 * 1024 * 1024;

    public function __construct(private readonly Contracts $contracts) {}

    /**
     * @param  resource  $archive
     * @param  array<string, string>  $keys  clés publiques Ed25519 de l'installation (32 octets), par identifiant
     * @return array{manifest: object, sha256: string, catalogue: string}
     */
    public function read($archive, array $keys, CarbonImmutable $now): array
    {
        $raw = $this->take($archive, 'manifest.json', self::MAX_MANIFEST);
        $signature = $this->take($archive, 'manifest.sig', SODIUM_CRYPTO_SIGN_BYTES);
        $key = $keys[$this->keyId($raw)] ?? throw new BundleRejected('UNKNOWN_KEY');
        if (strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES || ! sodium_crypto_sign_verify_detached($signature, $raw, $key)) {
            throw new BundleRejected('SIGNATURE_INVALID');
        }
        $manifest = $this->json($raw);
        if ($this->contracts->validateSchema('bundle-manifest.v1.json', $manifest) !== []) {
            throw new BundleRejected('MANIFEST_INVALID');
        }
        if (! CarbonImmutable::parse($manifest->expires_at)->greaterThan($now)) {
            throw new BundleRejected('EXPIRED');
        }
        if (CarbonImmutable::parse($manifest->issued_at)->greaterThan($now->addMinutes(10))) {
            throw new BundleRejected('ISSUED_IN_FUTURE');
        }
        $catalogue = null;
        $seen = [];
        foreach ($manifest->files as $file) {
            if (isset($seen[$file->path])) {
                throw new BundleRejected('MANIFEST_INVALID');
            }
            $seen[$file->path] = true;
            $keep = $file->path === self::CATALOGUE;
            if ($keep && $file->size_bytes > self::MAX_CATALOGUE) {
                throw new BundleRejected('CATALOGUE_TOO_LARGE');
            }
            $content = $this->file($archive, $file, $keep);
            if ($keep) {
                $catalogue = $content;
            }
        }
        // Deux blocs nuls terminent l'archive ; tout autre octet est un fichier que le manifeste n'annonce pas.
        while (! feof($archive)) {
            if (trim((string) fread($archive, 65536), "\0") !== '') {
                throw new BundleRejected('UNEXPECTED_ENTRY');
            }
        }
        if ($catalogue === null) {
            throw new BundleRejected('CATALOGUE_MISSING');
        }
        if ($this->contracts->validateSchema('support-catalogue.v1.json', $this->json($catalogue)) !== []) {
            throw new BundleRejected('CATALOGUE_INVALID');
        }

        return ['manifest' => $manifest, 'sha256' => hash('sha256', $raw), 'catalogue' => $catalogue];
    }

    /** Seul champ lu avant la signature : il ne sert qu'à choisir une clé déjà connue. */
    private function keyId(string $raw): string
    {
        $id = $this->json($raw)->signing_key_id ?? null;

        return is_string($id) ? $id : throw new BundleRejected('MANIFEST_INVALID');
    }

    private function json(string $raw): object
    {
        try {
            $value = json_decode($raw, false, 16, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new BundleRejected('JSON_INVALID');
        }

        return is_object($value) ? $value : throw new BundleRejected('JSON_INVALID');
    }

    /** @param resource $archive */
    private function take($archive, string $name, int $max): string
    {
        $size = $this->header($archive, $name);
        if ($size > $max) {
            throw new BundleRejected('ENTRY_TOO_LARGE');
        }

        return $this->bytes($archive, $size, true)[1];
    }

    /** @param resource $archive */
    private function file($archive, object $file, bool $keep): string
    {
        if ($this->header($archive, $file->path) !== $file->size_bytes) {
            throw new BundleRejected('CONTENT_MISMATCH');
        }
        [$sha256, $content] = $this->bytes($archive, $file->size_bytes, $keep);
        if (! hash_equals($file->sha256, $sha256)) {
            throw new BundleRejected('CONTENT_MISMATCH');
        }

        return $content;
    }

    /**
     * En-tête ustar de l'entrée attendue, et d'aucune autre : ni lien, ni répertoire, ni extension.
     *
     * @param  resource  $archive
     */
    private function header($archive, string $expected): int
    {
        $block = $this->exactly($archive, 512);
        $sum = array_sum(array_map(ord(...), str_split(substr_replace($block, str_repeat(' ', 8), 148, 8))));
        $octal = fn (int $offset, int $length): int => preg_match('/^ *([0-7]{1,11})[ \0]*$/D', substr($block, $offset, $length), $m) === 1 ? (int) octdec($m[1]) : throw new BundleRejected('ARCHIVE_INVALID');
        if (substr($block, 257, 5) !== 'ustar' || $octal(148, 8) !== $sum) {
            throw new BundleRejected('ARCHIVE_INVALID');
        }
        $prefix = rtrim(substr($block, 345, 155), "\0");
        $name = ($prefix === '' ? '' : "{$prefix}/").rtrim(substr($block, 0, 100), "\0");
        if (! in_array($block[156], ['0', "\0"], true) || $name !== $expected) {
            throw new BundleRejected('UNEXPECTED_ENTRY');
        }

        return $octal(124, 12);
    }

    /**
     * @param  resource  $archive
     * @return array{string, string} empreinte, contenu s'il est demandé
     */
    private function bytes($archive, int $size, bool $keep): array
    {
        $hash = hash_init('sha256');
        $content = '';
        for ($left = $size; $left > 0; $left -= strlen($chunk)) {
            $chunk = $this->exactly($archive, min($left, 1024 * 1024));
            hash_update($hash, $chunk);
            if ($keep) {
                $content .= $chunk;
            }
        }
        $padding = (512 - $size % 512) % 512;
        if ($padding > 0 && trim($this->exactly($archive, $padding), "\0") !== '') {
            throw new BundleRejected('ARCHIVE_INVALID');
        }

        return [hash_final($hash), $content];
    }

    /** @param resource $archive */
    private function exactly($archive, int $length): string
    {
        $data = $length < 1 ? '' : (string) stream_get_contents($archive, $length);

        return strlen($data) === $length ? $data : throw new BundleRejected('ARCHIVE_TRUNCATED');
    }
}
