#!/usr/bin/env bash
# Résolveur de dépendances avec de vrais gVisor, npm, Composer et registres (ADR-035). Root et accès aux registres requis. RUNSC : binaire runsc.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd); : "${RUNSC:?chemin de runsc requis}"
[ "$(id -u)" = 0 ] || { echo "root requis" >&2; exit 1; }
W=$(mktemp -d /tmp/guardian-resolver-XXXXXX); trap 'rm -rf "$W"' EXIT; chmod 755 "$W"; install -d -m 700 -o daemon "$W/relay" # comme en service : dossier fermé, à un autre compte
cp -rL --no-preserve=ownership "$(dirname "$RUNSC")" "$W/gvisor"; chmod -R go=u-w "$W/gvisor"
"$ROOT/deploy/scripts/export-runtimes.sh" "$W/runtimes"
cat > "$W/resolver.yaml" <<Y
socket: $W/r.sock
agent_uid: $(id -u nobody)
runsc: $W/gvisor/$(basename "$RUNSC")
runtimes_dir: $W/runtimes
relay_socket: $W/relay/relay.sock
relay_exception_socket: $W/relay/exception.sock
state_dir: $W/state
Y
cd "$ROOT/agent"; export CGO_ENABLED=0
GUARDIAN_TEST_RESOLVER=$W/resolver.yaml go test -count=1 -v -run RealResolution ./internal/sandbox/launcher
echo "résolveur : réussi"
