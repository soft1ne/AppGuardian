<?php

return [
    'name' => 'AppGuardian',
    // Le tableau de bord Horizon est désactivé (voir AppServiceProvider) : aucune route exposée.
    'domain' => null,
    'path' => 'horizon',
    'use' => 'default',
    'prefix' => 'ag:'.env('GUARDIAN_INSTALLATION', 'default').':horizon:',
    'middleware' => ['web'],
    'waits' => ['redis:default' => 60],
    'trim' => ['recent' => 60, 'pending' => 60, 'completed' => 60, 'recent_failed' => 1440, 'failed' => 1440, 'monitored' => 1440],
    'silenced' => [],
    'silenced_tags' => [],
    'metrics' => ['trim_snapshots' => ['job' => 24, 'queue' => 24]],
    'fast_termination' => false,
    'memory_limit' => 64,
    'defaults' => [
        'supervisor-1' => [
            'connection' => 'redis',
            'queue' => ['default'],
            'balance' => 'auto',
            'maxProcesses' => 4,
            'maxTime' => 3600,
            'maxJobs' => 1000,
            'memory' => 128,
            'tries' => 3,
            'timeout' => 300, // enregistrement d'un inventaire de taille maximale
            'nice' => 0,
        ],
    ],
    'environments' => ['production' => ['supervisor-1' => []], 'local' => ['supervisor-1' => []]],
];
