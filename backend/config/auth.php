<?php

use App\Domain\Identity\User;

return [
    'defaults' => ['guard' => 'web', 'passwords' => 'users'],
    'guards' => ['web' => ['driver' => 'session', 'provider' => 'users']],
    'providers' => ['users' => ['driver' => 'active-users', 'model' => User::class]],
    'passwords' => [],
    'password_timeout' => 10800,
];
