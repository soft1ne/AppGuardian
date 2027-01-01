<?php

use App\Infrastructure\Crypto\SecretEnv;

return [
    'name' => 'AppGuardian',
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', false),
    'url' => env('APP_URL', 'http://localhost'),
    'timezone' => 'UTC',
    'locale' => 'fr',
    'fallback_locale' => 'en',
    'cipher' => 'AES-256-CBC',
    'key' => SecretEnv::get('APP_KEY'),
    'previous_keys' => [],
    'maintenance' => ['driver' => 'file'],
];
