#!/usr/bin/env bash
# Qualification du connecteur sur un vrai GitLab jetable : peuplement, puis tests de l'agent.
set -euo pipefail
cd "$(dirname "$0")/../.."
export LAB_DIR=${LAB_DIR:-$(mktemp -d)}
[ -f "$LAB_DIR/lab.json" ] || tests/gitlab/seed.sh
cd agent && go test -count=1 -tags gitlab -run TestRealGitLab -v ./internal/scan
