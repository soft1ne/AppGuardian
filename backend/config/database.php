<?php

use App\Infrastructure\Crypto\SecretEnv;

$redis = [
    'host' => env('REDIS_HOST', '127.0.0.1'),
    'port' => env('REDIS_PORT', '6379'),
    'username' => env('REDIS_USERNAME'),
    'password' => SecretEnv::get('REDIS_PASSWORD'),
    'timeout' => 2.0,
    'read_write_timeout' => 30,
];

return [
    'default' => 'pgsql',
    'connections' => [
        // Rôle applicatif guardian_app, soumis à la RLS. Les migrations utilisent un autre compte via l'environnement.
        'pgsql' => [
            'driver' => 'pgsql',
            'host' => env('DB_HOST', '127.0.0.1'),
            'port' => env('DB_PORT', '5432'),
            'database' => env('DB_DATABASE', 'guardian'),
            'username' => env('DB_USERNAME', 'guardian_app'),
            'password' => SecretEnv::get('DB_PASSWORD'),
            'charset' => 'utf8',
            'search_path' => 'public',
            'timezone' => 'UTC',
            'sslmode' => env('DB_SSLMODE', 'prefer'),
            'application_name' => 'appguardian',
            'connect_timeout' => 5,
        ],
    ],
    'migrations' => ['table' => 'migrations', 'update_date_on_publish' => false],
    'redis' => [
        'client' => 'predis',
        'options' => ['prefix' => 'ag:'.env('GUARDIAN_INSTALLATION', 'default').':v1:'],
        'default' => $redis + ['database' => '0'],
        'cache' => $redis + ['database' => '0'],
    ],
];
