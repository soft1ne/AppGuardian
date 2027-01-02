<?php

use App\Infrastructure\Crypto\SecretEnv;

// Valeurs initiales de la section 6.2 du dossier.
return [
    'contracts_path' => env('GUARDIAN_CONTRACTS_PATH', dirname(base_path()).'/contracts'),
    // ADR-020 : sans effet hors des environnements local et testing.
    'development_job_types' => (bool) env('GUARDIAN_DEVELOPMENT_JOB_TYPES', false),
    'trusted_proxies' => array_values(array_filter(explode(',', (string) env('GUARDIAN_TRUSTED_PROXIES', '')))),
    'storage_path' => env('GUARDIAN_STORAGE_PATH', storage_path('app/artifacts')),
    'agents' => [
        'offline_after' => 90,
        'token_ttl_days' => 30,
        'rotation_grace' => 120,
        'default_capacity' => 2,
    ],
    // Attentes longues simultanées : une par agent, puis ces plafonds. Garder total nettement sous GUARDIAN_HTTP_MAX_THREADS (64).
    'polling' => [
        'per_organization' => (int) env('GUARDIAN_POLLS_PER_ORGANIZATION', 16),
        'total' => (int) env('GUARDIAN_POLLS_TOTAL', 40),
    ],
    'jobs' => [
        'lease_seconds' => (int) env('GUARDIAN_LEASE_SECONDS', 90),
        'max_attempts' => 3, // exécutions démarrées
        'max_deliveries' => 10, // attributions, démarrées ou non (ADR-030)
        'retry_delays' => array_map('intval', explode(',', (string) env('GUARDIAN_RETRY_DELAYS', '30,120'))),
        'retry_jitter' => (int) env('GUARDIAN_RETRY_JITTER', 10),
        'poll_interval_ms' => 1000,
        'limits' => ['max_input_bytes' => 536870912, 'max_artifact_bytes' => 20971520, 'cpu_seconds' => 600],
    ],
    'retention' => ['staging_hours' => 24, 'idempotency_hours' => 24, 'report_days' => (int) env('GUARDIAN_REPORT_DAYS', 30), 'evidence_days' => (int) env('GUARDIAN_EVIDENCE_DAYS', 365)],
    'storage' => ['default_quota_bytes' => (int) env('GUARDIAN_STORAGE_QUOTA_BYTES', 5368709120)],
    // Au-delà, une analyse reste consultable mais est présentée comme périmée.
    'freshness' => ['knowledge_days' => 7, 'scan_days' => 30],
    'inventory' => ['max_active_scans' => (int) env('GUARDIAN_MAX_ACTIVE_SCANS', 50), 'max_failures' => 10],
    // Veille sans commit ni clic : âge de la dernière analyse à partir duquel une nouvelle est lancée.
    'watch' => ['scan_interval_hours' => max(1, min(720, (int) env('GUARDIAN_SCAN_INTERVAL_HOURS', 24)))],
    // Relecture, par l'agent, des demandes de modification ouvertes.
    'remediation' => ['observe_minutes' => max(1, min(1440, (int) env('GUARDIAN_OBSERVE_MINUTES', 15)))],
    'bundles' => ['keys' => env('GUARDIAN_BUNDLE_KEYS', '/etc/guardian/bundle-keys.json')],
    // Sans serveur d'envoi, les alertes restent dans l'interface : aucune fonction n'en dépend.
    'mail' => ['dsn' => SecretEnv::get('GUARDIAN_MAIL_DSN'), 'from' => env('GUARDIAN_MAIL_FROM', 'AppGuardian <appguardian@localhost>')],
    'outbox' => ['redispatch_after' => (int) env('GUARDIAN_OUTBOX_REDISPATCH', 60)],
];
