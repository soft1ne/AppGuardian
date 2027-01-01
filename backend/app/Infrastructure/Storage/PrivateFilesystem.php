<?php

declare(strict_types=1);

namespace App\Infrastructure\Storage;

use App\Support\Problem;
use InvalidArgumentException;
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

    public function delete(string $key): void
    {
        $path = $this->path($key);
        if (is_file($path) && ! unlink($path)) {
            throw new RuntimeException('Suppression de l\'artefact impossible.');
        }
    }

    private function path(string $key): string
    {
        if (! preg_match('#^org/[0-9a-f-]{36}/jobs/[0-9a-f-]{36}/attempts/[0-9a-f-]{36}/[0-9a-f]{32}$#', $key)) {
            throw new InvalidArgumentException('Clé d\'objet invalide.');
        }

        return $this->root.'/'.$key;
    }
}
