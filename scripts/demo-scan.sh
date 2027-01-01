#!/usr/bin/env bash
# Démonstration de phase 3 : interface, agents, lanceur gVisor, scanners réels, enregistrement. Root, RUNSC et TRIVY_DB_DIR requis (voir test-sandbox.sh).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
: "${RUNSC:?chemin de runsc requis}" "${TRIVY_DB_DIR:?cache Trivy requis}"
[ "$(id -u)" = 0 ] || { echo "root requis : gVisor crée des espaces de noms et des cgroups" >&2; exit 1; }
W=$(mktemp -d /tmp/guardian-demo-XXXXXX)
trap 'rm -rf "$W"' EXIT
chmod 755 "$W"
"$ROOT/deploy/scripts/export-scanners.sh" "$W/tools"
cp -rL --no-preserve=ownership "$(dirname "$RUNSC")" "$W/gvisor"; cp -rL --no-preserve=ownership "$TRIVY_DB_DIR" "$W/trivy"; chmod -R go=u-w "$W/gvisor" "$W/trivy"
mkdir -p "$W/empty/db" # base absente : panne réelle de Trivy
(cd "$ROOT/agent" && CGO_ENABLED=0 go build -o "$W/guardian-sandbox" ./cmd/guardian-sandbox)
cd "$ROOT/tests/e2e"; GUARDIAN_DEMO_DIR=$W GUARDIAN_DEMO_RUNSC=$W/gvisor/$(basename "$RUNSC") node scan.mjs "$@"
