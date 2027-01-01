#!/usr/bin/env bash
# Lanceur de scanners avec de vrais gVisor et outils, puis chaîne complète depuis un vrai serveur Git. Root requis.
# RUNSC : binaire runsc ; TRIVY_DB_DIR : cache Trivy (db/trivy.db, db/metadata.json).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
: "${RUNSC:?chemin de runsc requis}" "${TRIVY_DB_DIR:?cache Trivy requis}"
[ "$(id -u)" = 0 ] || { echo "root requis : gVisor crée des espaces de noms et des cgroups" >&2; exit 1; }
W=$(mktemp -d /tmp/guardian-sandbox-XXXXXX); PID=
trap '[ -z "$PID" ] || { kill "$PID"; wait "$PID"; } 2>/dev/null; rm -rf "$W"' EXIT
"$ROOT/deploy/scripts/export-scanners.sh" "$W/tools"
cat > "$W/sandbox.yaml" <<Y
socket: $W/s.sock
agent_uid: $(id -u nobody)
runsc: $RUNSC
tools_dir: $W/tools
trivy_db_dir: $TRIVY_DB_DIR
state_dir: $W/state
max_db_age: 8760h # la base de test peut être ancienne ; la fraîcheur a ses propres tests
Y
cd "$ROOT/agent"; export CGO_ENABLED=0
GUARDIAN_TEST_SANDBOX=$W/sandbox.yaml go test -count=1 ./internal/sandbox/launcher
go build -o "$W/guardian-sandbox" ./cmd/guardian-sandbox
chmod 755 "$W"; go test -c -o "$W/scan.test" ./internal/scan
"$W/guardian-sandbox" serve --config "$W/sandbox.yaml" 2> "$W/log" & PID=$!
for _ in $(seq 100); do [ -S "$W/s.sock" ] && break; kill -0 "$PID" || { cat "$W/log"; exit 1; }; sleep 0.1; done
# L'agent n'est pas root : il ne dispose que du socket.
cd internal/scan; GUARDIAN_TEST_SOCKET=$W/s.sock setpriv --reuid nobody --regid nogroup --clear-groups env HOME=/tmp "$W/scan.test" -test.run EndToEnd -test.v
cat "$W/log"; kill "$PID"; wait "$PID"; PID=
[ -z "$(ls -A "$W/state/work")" ] && ! pgrep -f "$W/state" || { echo "traces restantes après l'arrêt" >&2; exit 1; }
echo "sandbox : réussi"
