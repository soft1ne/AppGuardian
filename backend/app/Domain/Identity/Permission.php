<?php

declare(strict_types=1);

namespace App\Domain\Identity;

/** Matrice RBAC (dossier 4.4), limitée aux actions qui existent. Tout le reste est refusé. */
enum Permission: string
{
    case ManageInfrastructure = 'infrastructure.manage';
    case ReadInfrastructure = 'infrastructure.read';
    case WriteApplications = 'applications.write';
    case ReadApplications = 'applications.read';
    case RunScans = 'scans.run';
    case ReadFindings = 'findings.read';
    case ReadRawEvidence = 'evidence.read';
    case ReadJobs = 'jobs.read';
    case ReadAudit = 'audit.read';
    case PrepareRemediations = 'remediations.prepare';
    case ApproveRemediations = 'remediations.approve';
    case PublishRemediations = 'remediations.publish';
    case ManageRemediationPolicy = 'remediations.govern';
    case ApproveExceptions = 'exceptions.approve';

    /** @return list<Role> */
    public function roles(): array
    {
        return match ($this) {
            self::ManageInfrastructure => [Role::Owner, Role::Admin],
            self::ReadInfrastructure => [Role::Owner, Role::Admin, Role::Security, Role::Maintainer],
            self::WriteApplications => [Role::Owner, Role::Admin, Role::Maintainer],
            self::RunScans, self::PrepareRemediations, self::PublishRemediations => [Role::Owner, Role::Admin, Role::Security, Role::Maintainer],
            self::ReadAudit, self::ReadRawEvidence, self::ApproveRemediations, self::ManageRemediationPolicy, self::ApproveExceptions => [Role::Owner, Role::Admin, Role::Security],
            self::ReadApplications, self::ReadJobs, self::ReadFindings => Role::cases(),
        };
    }
}
