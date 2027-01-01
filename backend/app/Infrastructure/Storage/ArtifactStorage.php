<?php

declare(strict_types=1);

namespace App\Infrastructure\Storage;

interface ArtifactStorage
{
    /**
     * Écrit le flux sans dépasser $maxBytes.
     *
     * @param  resource  $stream
     * @return array{size: int, sha256: string}
     */
    public function write(string $key, $stream, int $maxBytes): array;

    public function delete(string $key): void;
}
