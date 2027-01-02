<?php

declare(strict_types=1);

namespace App\Infrastructure\Storage;

use App\Support\Problem;
use FilesystemIterator;
use InvalidArgumentException;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use RuntimeException;

/** Stockage privé sur un hôte unique. Les clés sont générées par le serveur, jamais par un client. */
final class PrivateFilesystem implements ArtifactStorage
{
    public function __construct(private readonly string $root) {}

    public function write(string $key, $stream, int $maxBytes): array
    {
        $path = $this->path($key);
        if (! is_dir(dirname($path)) && ! @mkdir(dirname($path), 0700, true) && ! is_dir(dirname($path))) {
            throw new RuntimeException('Stockage des artefacts indisponible.');
        }
        $out = @fopen($path, 'xb') ?: throw new RuntimeException('Stockage des artefacts indisponible.');
        chmod($path, 0600);
        $hash = hash_init('sha256');
        $size = 0;
        try {
            while (! feof($stream)) {
                $chunk = fread($stream, 65536);
                if ($chunk === false) {
                    throw new RuntimeException('Lecture du flux interrompue.');
                }
                $size += strlen($chunk);
                if ($size > $maxBytes) {
                    throw new Problem(413, 'PAYLOAD_TOO_LARGE', 'Contenu trop volumineux');
                }
                hash_update($hash, $chunk);
                if (fwrite($out, $chunk) !== strlen($chunk)) {
                    throw new RuntimeException('Écriture de l\'artefact incomplète.');
                }
            }
            if (! fflush($out) || ! fsync($out)) {
                throw new RuntimeException('Écriture de l\'artefact incomplète.');
            }
        } finally {
            fclose($out);
        }

        return ['size' => $size, 'sha256' => hash_final($hash)];
    }

    public function read(string $key)
    {
        return @fopen($this->path($key), 'rb') ?: throw new RuntimeException('Artefact illisible.');
    }

    public function olderThan(string $organizationId, int $seconds): iterable
    {
        $base = "{$this->root}/org/{$organizationId}";
        if (! preg_match('/^[0-9a-f-]{36}$/D', $organizationId) || ! is_dir($base)) {
            return;
        }
        $limit = time() - $seconds;
        foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS)) as $file) {
            if ($file->isFile() && ! $file->isLink() && $file->getMTime() < $limit) {
                yield substr($file->getPathname(), strlen($this->root) + 1);
            }
        }
    }

    public function delete(string $key): void
    {
        $path = $this->path($key);
        if (is_file($path) && ! unlink($path)) {
            throw new RuntimeException('Suppression de l\'artefact impossible.');
        }
    }

    private function path(string $key): string
    {
        if (! preg_match('#^org/[0-9a-f-]{36}/(jobs/[0-9a-f-]{36}/attempts|imports)/[0-9a-f-]{36}/[0-9a-f]{32}$#D', $key)) {
            throw new InvalidArgumentException('Clé d\'objet invalide.');
        }

        return $this->root.'/'.$key;
    }
}
