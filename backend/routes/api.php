<?php

use App\Domain\Identity\Permission;
use App\Http\Controllers\AgentProtocolController;
use App\Http\Controllers\ApplicationController;
use App\Http\Controllers\AuthController;
use App\Http\Controllers\CiController;
use App\Http\Controllers\ConnectionController;
use App\Http\Controllers\InfrastructureController;
use App\Http\Controllers\InventoryController;
use App\Http\Controllers\JobController;
use App\Http\Controllers\MaintenanceController;
use App\Http\Controllers\RemediationController;
use App\Http\Controllers\WatchController;
use App\Http\Middleware\AuthenticateAgent;
use App\Http\Middleware\AuthenticateMachine;
use App\Http\Middleware\EnterOrganization;
use App\Http\Middleware\RefuseAgentsAfterRestore;
use App\Http\Middleware\ValidateContract;
use Illuminate\Support\Facades\Route;

$uuid = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
Route::patterns(array_fill_keys(['org', 'application', 'pool', 'enrollment_token', 'agent', 'job', 'attempt', 'connection', 'scan', 'finding', 'artifact', 'action', 'machine_token', 'notification', 'import'], $uuid));
Route::pattern('artifact_key', '[a-z0-9][a-z0-9._-]{0,63}');

// --- Navigateur : session same-origin et CSRF
Route::middleware('browser')->group(function (): void {
    Route::get('auth/csrf', [AuthController::class, 'csrf'])->name('auth.csrf');
    Route::post('auth/login', [AuthController::class, 'login'])->middleware(ValidateContract::class)->name('auth.login');
    Route::middleware(['auth:web', ValidateContract::class])->group(function (): void {
        Route::post('auth/logout', [AuthController::class, 'logout'])->name('auth.logout');
        Route::get('me', [AuthController::class, 'me'])->name('me');
        Route::get('organizations', [AuthController::class, 'organizations'])->name('organizations.index');
    });

    // Ordre : identité → appartenance (404) → autorisation (403) → validation (4xx) → action, dans une transaction.
    Route::prefix('orgs/{org}')->middleware(['auth:web', EnterOrganization::class])->group(function (): void {
        $route = fn (string $method, string $uri, array $action, string $name, Permission $permission) => Route::match([$method], $uri, $action)
            ->name($name)->middleware(['can:'.$permission->value, ValidateContract::class]);

        $route('GET', 'overview', [InfrastructureController::class, 'overview'], 'overview.read', Permission::ReadApplications);
        $route('GET', 'applications', [ApplicationController::class, 'index'], 'applications.list', Permission::ReadApplications);
        $route('POST', 'applications', [ApplicationController::class, 'store'], 'applications.create', Permission::WriteApplications);
        $route('GET', 'applications/{application}', [ApplicationController::class, 'show'], 'applications.read', Permission::ReadApplications);
        $route('PATCH', 'applications/{application}', [ApplicationController::class, 'update'], 'applications.update', Permission::WriteApplications);
        $route('POST', 'applications/{application}/archive', [ApplicationController::class, 'archive'], 'applications.archive', Permission::WriteApplications);
        $route('GET', 'applications/{application}/environments', [ApplicationController::class, 'environments'], 'environments.list', Permission::ReadApplications);
        $route('POST', 'applications/{application}/environments', [ApplicationController::class, 'storeEnvironment'], 'environments.create', Permission::WriteApplications);
        $route('GET', 'applications/{application}/resources', [ConnectionController::class, 'resources'], 'resources.list', Permission::ReadApplications);
        $route('POST', 'applications/{application}/resources', [ConnectionController::class, 'link'], 'resources.link', Permission::WriteApplications);
        $route('GET', 'applications/{application}/scans', [InventoryController::class, 'scans'], 'scans.list', Permission::ReadFindings);
        $route('POST', 'applications/{application}/scans', [InventoryController::class, 'launch'], 'scans.create', Permission::RunScans);
        $route('GET', 'applications/{application}/maintenance', [MaintenanceController::class, 'plan'], 'maintenance.read', Permission::ReadFindings);
        $route('GET', 'maintenance-actions/{action}', [MaintenanceController::class, 'action'], 'maintenance_actions.read', Permission::ReadFindings);
        $route('POST', 'maintenance-actions/{action}/remediations', [RemediationController::class, 'prepare'], 'remediations.create', Permission::PrepareRemediations);
        $route('GET', 'applications/{application}/remediations', [RemediationController::class, 'index'], 'remediations.list', Permission::ReadFindings);
        $route('GET', 'remediations/{remediation}', [RemediationController::class, 'show'], 'remediations.read', Permission::ReadFindings);
        $route('POST', 'remediations/{remediation}/revisions', [RemediationController::class, 'revise'], 'remediations.revise', Permission::PrepareRemediations);
        $route('POST', 'remediations/{remediation}/approve', [RemediationController::class, 'decide'], 'remediations.decide', Permission::ApproveRemediations);
        $route('POST', 'remediations/{remediation}/publish', [RemediationController::class, 'publish'], 'remediations.publish', Permission::PublishRemediations);
        $route('POST', 'remediations/{remediation}/cancel', [RemediationController::class, 'cancel'], 'remediations.cancel', Permission::PrepareRemediations);
        $route('GET', 'remediations/{remediation}/patch', [RemediationController::class, 'patch'], 'remediations.patch', Permission::PrepareRemediations);
        $route('GET', 'remediation-policy', [RemediationController::class, 'policy'], 'remediation_policy.read', Permission::ReadFindings);
        $route('PUT', 'remediation-policy', [RemediationController::class, 'setPolicy'], 'remediation_policy.update', Permission::ManageRemediationPolicy);
        $route('GET', 'resources/{resource}/publication', [RemediationController::class, 'setting'], 'publication.read', Permission::ReadInfrastructure);
        $route('PUT', 'resources/{resource}/publication', [RemediationController::class, 'setSetting'], 'publication.update', Permission::ManageInfrastructure);
        $route('GET', 'policy-exceptions', [RemediationController::class, 'exceptions'], 'policy_exceptions.list', Permission::ReadFindings);
        $route('POST', 'policy-exceptions', [RemediationController::class, 'requestException'], 'policy_exceptions.create', Permission::PrepareRemediations);
        $route('POST', 'policy-exceptions/{exception}/decide', [RemediationController::class, 'decideException'], 'policy_exceptions.decide', Permission::ApproveExceptions);
        $route('GET', 'remediation-control', [RemediationController::class, 'control'], 'remediation_control.read', Permission::ReadFindings);
        // Arrêter est toujours plus sûr que continuer : le droit est plus large que celui de reprendre.
        $route('POST', 'remediation-control/stop', [RemediationController::class, 'stop'], 'remediation_control.stop', Permission::PrepareRemediations);
        $route('POST', 'remediation-control/resume', [RemediationController::class, 'resume'], 'remediation_control.resume', Permission::ManageRemediationPolicy);
        $route('GET', 'applications/{application}/deployments', [MaintenanceController::class, 'deployments'], 'deployments.list', Permission::ReadApplications);
        $route('POST', 'applications/{application}/deployments', [MaintenanceController::class, 'declare'], 'deployments.declare', Permission::WriteApplications);
        $route('GET', 'applications/{application}/exposures', [MaintenanceController::class, 'exposures'], 'exposures.list', Permission::ReadFindings);
        $route('GET', 'applications/{application}/imports', [MaintenanceController::class, 'imports'], 'imports.list', Permission::ReadFindings);
        $route('GET', 'scans/{scan}', [InventoryController::class, 'scan'], 'scans.read', Permission::ReadFindings);
        $route('GET', 'applications/{application}/snapshots', [InventoryController::class, 'snapshots'], 'snapshots.list', Permission::ReadFindings);
        $route('GET', 'applications/{application}/components', [InventoryController::class, 'components'], 'components.list', Permission::ReadFindings);
        $route('GET', 'findings', [InventoryController::class, 'findings'], 'findings.list', Permission::ReadFindings);
        $route('GET', 'findings/{finding}', [InventoryController::class, 'finding'], 'findings.read', Permission::ReadFindings);
        $route('GET', 'findings/{finding}/observations', [InventoryController::class, 'observations'], 'observations.list', Permission::ReadFindings);
        $route('GET', 'artifacts/{artifact}/download', [InventoryController::class, 'download'], 'artifacts.download', Permission::ReadRawEvidence);
        $route('GET', 'connections', [ConnectionController::class, 'index'], 'connections.list', Permission::ReadInfrastructure);
        $route('POST', 'connections', [ConnectionController::class, 'store'], 'connections.create', Permission::ManageInfrastructure);
        $route('GET', 'connections/{connection}', [ConnectionController::class, 'show'], 'connections.read', Permission::ReadInfrastructure);
        $route('POST', 'connections/{connection}/verify', [ConnectionController::class, 'verify'], 'connections.verify', Permission::ManageInfrastructure);
        $route('GET', 'zones', [InfrastructureController::class, 'zones'], 'zones.list', Permission::ReadInfrastructure);
        $route('POST', 'zones', [InfrastructureController::class, 'storeZone'], 'zones.create', Permission::ManageInfrastructure);
        $route('GET', 'pools', [InfrastructureController::class, 'pools'], 'pools.list', Permission::ReadInfrastructure);
        $route('POST', 'pools', [InfrastructureController::class, 'storePool'], 'pools.create', Permission::ManageInfrastructure);
        $route('PATCH', 'pools/{pool}', [InfrastructureController::class, 'updatePool'], 'pools.update', Permission::ManageInfrastructure);
        $route('GET', 'machine-tokens', [CiController::class, 'tokens'], 'machine_tokens.list', Permission::ReadInfrastructure);
        $route('POST', 'machine-tokens', [CiController::class, 'storeToken'], 'machine_tokens.create', Permission::ManageInfrastructure);
        $route('POST', 'machine-tokens/{machine_token}/revoke', [CiController::class, 'revokeToken'], 'machine_tokens.revoke', Permission::ManageInfrastructure);
        $route('GET', 'watch', [WatchController::class, 'show'], 'watch.read', Permission::ReadApplications);
        $route('GET', 'notifications', [WatchController::class, 'notifications'], 'notifications.list', Permission::ReadFindings);
        $route('POST', 'notifications/{notification}/acknowledge', [WatchController::class, 'acknowledge'], 'notifications.acknowledge', Permission::RunScans);
        // Réglage personnel : il ne concerne que l'adresse du compte connecté.
        $route('GET', 'notification-preference', [WatchController::class, 'preference'], 'notification_preference.read', Permission::ReadFindings);
        $route('PUT', 'notification-preference', [WatchController::class, 'setPreference'], 'notification_preference.update', Permission::ReadFindings);
        $route('POST', 'pools/{pool}/enrollment-tokens', [InfrastructureController::class, 'storeEnrollmentToken'], 'enrollment_tokens.create', Permission::ManageInfrastructure);
        $route('POST', 'enrollment-tokens/{enrollment_token}/revoke', [InfrastructureController::class, 'revokeEnrollmentToken'], 'enrollment_tokens.revoke', Permission::ManageInfrastructure);
        $route('GET', 'agents', [InfrastructureController::class, 'agents'], 'agents.list', Permission::ReadInfrastructure);
        $route('POST', 'agents/{agent}/revoke', [InfrastructureController::class, 'revokeAgent'], 'agents.revoke', Permission::ManageInfrastructure);
        $route('GET', 'jobs', [JobController::class, 'index'], 'jobs.list', Permission::ReadJobs);
        $route('GET', 'jobs/{job}', [JobController::class, 'show'], 'jobs.read', Permission::ReadJobs);
        $route('POST', 'jobs/{job}/cancel', [JobController::class, 'cancel'], 'jobs.cancel', Permission::RunScans);
        $route('GET', 'audit-events', [InfrastructureController::class, 'auditEvents'], 'audit.list', Permission::ReadAudit);
    });
});

// --- CI : jeton limité à une application, sans session ni CSRF. Fermé comme les agents après une restauration.
Route::prefix('ci')->middleware(RefuseAgentsAfterRestore::class)->name('ci.')->group(function (): void {
    $route = fn (string $method, string $uri, string $action, string $name, string $ability) => Route::match([$method], $uri, [CiController::class, $action])->name($name)->middleware([AuthenticateMachine::class.':'.$ability, ValidateContract::class]);
    $route('POST', 'sboms', 'sbom', 'sboms.import', 'sbom.write');
    $route('GET', 'sboms/{import}', 'showImport', 'sboms.read', 'sbom.write');
    $route('POST', 'deployments', 'deployment', 'deployments.attest', 'deployment.write');
});

// --- Agents : jeton machine, sans session ni CSRF
Route::prefix('agents')->middleware(RefuseAgentsAfterRestore::class)->name('agent.')->group(function (): void {
    Route::post('enroll', [AgentProtocolController::class, 'enroll'])->middleware(ValidateContract::class)->name('enroll');
    Route::middleware([AuthenticateAgent::class, ValidateContract::class])->group(function (): void {
        Route::post('rotate-token', [AgentProtocolController::class, 'rotate'])->name('rotate');
        Route::post('heartbeat', [AgentProtocolController::class, 'heartbeat'])->name('heartbeat');
        Route::post('jobs/claim', [AgentProtocolController::class, 'claim'])->name('claim');
        Route::prefix('jobs/{job}/attempts/{attempt}')->group(function (): void {
            Route::post('start', [AgentProtocolController::class, 'start'])->name('start');
            Route::post('heartbeat', [AgentProtocolController::class, 'heartbeatAttempt'])->name('attempt_heartbeat');
            Route::post('complete', [AgentProtocolController::class, 'complete'])->name('complete');
            Route::post('fail', [AgentProtocolController::class, 'fail'])->name('fail');
            Route::get('inputs/{artifact}', [AgentProtocolController::class, 'input'])->name('input');
            Route::put('artifacts/{artifact_key}', [AgentProtocolController::class, 'artifact'])->name('artifact');
        });
    });
});
