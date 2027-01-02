<?php

declare(strict_types=1);

namespace App\Domain\Tenancy;

use Closure;
use Illuminate\Support\Facades\DB;
use LogicException;

/**
 * Seul point d'accès aux données tenant. Le contexte est transaction-local : il disparaît
 * au commit comme au rollback, même si la connexion est réutilisée.
 */
final class TenantContext
{
    private ?string $organizationId = null;

    public function id(): string
    {
        return $this->organizationId ?? throw new LogicException('Accès tenant hors contexte.');
    }

    /**
     * @template T
     *
     * @param  Closure(): T  $callback
     * @return T
     */
    public function run(string $organizationId, Closure $callback): mixed
    {
        if ($this->organizationId === $organizationId) {
            return $callback();
        }
        $this->assertTopLevel();

        return DB::transaction(fn () => $this->enter($organizationId, $callback));
    }

    /**
     * Valide une identité puis ouvre le contexte du tenant obtenu, dans la même transaction.
     * La résolution ne voit que les lignes prouvées par $value (policies *_self et *_possession).
     *
     * @template T
     *
     * @param  'app.user_id'|'app.credential_hash'  $setting
     * @param  Closure(): ?string  $resolve  retourne l'organisation autorisée, ou null
     * @param  Closure(): T  $callback
     * @param  Closure(): never  $denied
     * @return T
     */
    public function resolve(string $setting, string $value, Closure $resolve, Closure $callback, Closure $denied): mixed
    {
        $this->assertTopLevel();

        return DB::transaction(function () use ($setting, $value, $resolve, $callback, $denied) {
            $this->set($setting, $value);
            $organizationId = $resolve();
            $this->set($setting, '');

            return $organizationId === null ? $denied() : $this->enter($organizationId, $callback);
        });
    }

    /**
     * Lecture limitée aux appartenances de l'utilisateur, sans contexte tenant.
     *
     * @template T
     *
     * @param  Closure(): T  $callback
     * @return T
     */
    public function asUser(string $userId, Closure $callback): mixed
    {
        $this->assertTopLevel();

        return DB::transaction(function () use ($userId, $callback) {
            $this->set('app.user_id', $userId);

            return $callback();
        });
    }

    /** @param Closure(): mixed $callback */
    private function enter(string $organizationId, Closure $callback): mixed
    {
        $this->set('app.tenant_id', $organizationId);
        $this->organizationId = $organizationId;
        try {
            return $callback();
        } finally {
            $this->organizationId = null;
        }
    }

    private function set(string $setting, string $value): void
    {
        DB::selectOne('SELECT set_config(?, ?, true)', [$setting, $value]);
    }

    private function assertTopLevel(): void
    {
        if ($this->organizationId !== null || DB::transactionLevel() !== 0) {
            throw new LogicException('Changement de contexte tenant interdit dans une transaction ouverte.');
        }
    }
}
