# ADR-012 — Scanners épinglés et fonctionnement hors ligne

Statut : **preuve acquise** (amd64) ; redistribution de la base **en attente de revue juridique**.

## Décision
Trivy 0.77.0, Syft 1.58.0 et Gitleaks 8.30.1, épinglés par digest dans `versions.lock`. Options retenues :
`--skip-db-update --skip-java-db-update --offline-scan --skip-version-check --cache-backend memory` pour Trivy,
`SYFT_CHECK_FOR_APP_UPDATE=false` pour Syft, `--redact=100 --exit-code 0` pour Gitleaks.

`--skip-check-update`, cité par le dossier, concerne les checks de configuration. Il est inutile avec `--scanners vuln` et n'est pas employé.

## Preuves
`docs/spikes/phase-0.md`. Les mêmes CVE sortent du dépôt et de sa SBOM, ce qui valide `sbom.rescan` pour npm et Composer.

## Conséquences
- Toute montée de version rejoue `make spike`.
- Les images OCI sont extraites en layout avant Trivy.
- Le mode BYO de la base doit rester possible tant que la redistribution n'est pas tranchée.
