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

    /** @return resource */
    public function read(string $key);

    public function delete(string $key): void;

    /**
     * Objets d'une organisation non modifiés depuis $seconds.
     *
     * @return iterable<string> clés
     */
    public function olderThan(string $organizationId, int $seconds): iterable;
}
