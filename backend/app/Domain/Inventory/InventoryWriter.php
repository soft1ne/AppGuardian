<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use App\Domain\Tenancy\TenantContext;
use App\Infrastructure\Storage\ArtifactStorage;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;

/**
 * Lecture et enregistrement d'un inventaire, communs aux analyses de dépôt et aux évaluations de SBOM.
 *
 * @phpstan-import-type ComponentLine from InventoryReader
 * @phpstan-import-type FindingLine from InventoryReader
 */
final class InventoryWriter
{
    public const int BATCH = 500;

    public function __construct(private readonly TenantContext $context, private readonly ArtifactStorage $storage, private readonly InventoryReader $reader) {}

    /** Propriété : même organisation (RLS), même tentative, même clé, contenu déjà vérifié à la réception. */
    public function artifact(string $attemptId, string $id, string $key): object
    {
        return DB::selectOne("SELECT id, object_key, sha256, size_bytes FROM artifacts WHERE id = ? AND job_attempt_id = ? AND artifact_key = ? AND state = 'ready'", [$id, $attemptId, $key])
            ?? throw new InvalidInventory('ARTIFACT_MISSING');
    }

    /**
     * @param  array{components: int, findings: int}  $counts
     * @return \Generator<int, ComponentLine|FindingLine>
     */
    public function lines(object $artifact, array $counts): \Generator
    {
        $stream = $this->storage->read($artifact->object_key);
        try {
            yield from $this->reader->read($stream, $counts, $artifact->sha256);
        } finally {
            fclose($stream);
        }
    }

    /** @param list<ComponentLine> $lines */
    public function components(string $snapshotId, array $lines): void
    {
        $rows = [];
        foreach ($lines as $line) {
            $rows[$hash = ComponentIdentity::hash($line['type'], $line)] = ['id' => (string) Str::uuid7(), 'identity_hash' => $hash] + $line;
        }
        $json = json_encode(array_values($rows), JSON_THROW_ON_ERROR);
        ComponentIdentity::insert($this->context->id(), $json);
        DB::insert(
            'INSERT INTO snapshot_components (organization_id, snapshot_id, component_id, locations)
             SELECT c.organization_id, ?, c.id, r.locations FROM jsonb_to_recordset(?::jsonb) AS r(identity_hash text, locations jsonb) CROSS JOIN LATERAL (SELECT organization_id, id FROM components WHERE organization_id = ? AND identity_hash = r.identity_hash OFFSET 0) c
             ON CONFLICT (organization_id, snapshot_id, component_id) DO NOTHING',
            [$snapshotId, $json, $this->context->id()],
        );
    }

    public function keep(string $attemptId, int $days, ?string $id = null, ?string $kind = null): void
    {
        DB::update(
            "UPDATE artifacts SET expires_at = clock_timestamp() + make_interval(days => ?), kind = COALESCE(?, kind) WHERE job_attempt_id = ? AND id = COALESCE(?::uuid, id) AND state = 'ready'",
            [$days, $kind, $attemptId, $id],
        );
    }
}
