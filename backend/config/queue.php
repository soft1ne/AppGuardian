<?php

// La table « jobs » appartient au domaine (missions agents) : aucun driver de file en base.
// L'outbox PostgreSQL rejoue les effets perdus ; aucun stockage de jobs échoués n'est requis.
return [
    'default' => env('QUEUE_CONNECTION', 'redis'),
    'connections' => [
        'sync' => ['driver' => 'sync'],
        'redis' => [
            'driver' => 'redis',
            'connection' => 'default',
            'queue' => 'default',
            'retry_after' => 330, // supérieur au délai d'Horizon
            'block_for' => null,
            'after_commit' => true,
        ],
    ],
    'failed' => ['driver' => 'null'],
];
