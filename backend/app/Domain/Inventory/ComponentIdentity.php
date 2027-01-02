<?php

declare(strict_types=1);

namespace App\Domain\Inventory;

use Illuminate\Support\Facades\DB;

/** Identité d'un composant (dossier 9.3) : purl normalisée si elle existe, sinon écosystème, nom et version. */
final class ComponentIdentity
{
    /** @param array{ecosystem: string, name: string, version: string, purl: ?string} $package */
    public static function hash(string $type, array $package): string
    {
        return hash('sha256', json_encode([$type, $package['ecosystem'], $package['purl'], $package['name'], $package['version']], JSON_THROW_ON_ERROR));
    }

    /** @param string $rows tableau JSON : id, type, ecosystem, name, version, purl, identity_hash */
    public static function insert(string $organizationId, string $rows): void
    {
        DB::insert(
            'INSERT INTO components (id, organization_id, type, ecosystem, name, version, purl, identity_hash)
             SELECT r.id, ?, r.type, r.ecosystem, r.name, r.version, r.purl, r.identity_hash
             FROM jsonb_to_recordset(?::jsonb) AS r(id uuid, type text, ecosystem text, name text, version text, purl text, identity_hash text)
             ON CONFLICT (organization_id, identity_hash) DO NOTHING',
            [$organizationId, $rows],
        );
    }
}
