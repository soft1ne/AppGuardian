<?php

declare(strict_types=1);

namespace App\Domain\Identity;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Foundation\Auth\User as Authenticatable;

/**
 * @property string $id
 * @property string $email
 * @property string $status
 */
final class User extends Authenticatable
{
    use HasUuids;

    protected $guarded = [];

    protected $hidden = ['password_hash'];

    protected $authPasswordName = 'password_hash';

    /** Pas de « se souvenir de moi » : aucune session persistante. */
    protected $rememberTokenName = '';

    /** @return array<string, string> */
    protected function casts(): array
    {
        return ['password_hash' => 'hashed', 'last_login_at' => 'immutable_datetime'];
    }

    public static function normalizeEmail(string $email): string
    {
        return mb_strtolower(trim($email));
    }
}
