#!/usr/bin/env bash
# Compare l'analyse directe de Trivy et la relecture d'une SBOM, image par image. Preuve exigée avant d'étendre Qualification.php.
# TRIVY_DB_DIR : cache Trivy ; OUT : dossier de travail ; arguments : images locales. Sans argument : images de référence et images SYNTHETIC.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
: "${TRIVY_DB_DIR:?cache Trivy requis}" "${OUT:?dossier de travail requis}"
mkdir -p "$OUT/tmp" "$OUT/r"; export TMPDIR=$OUT/tmp SYFT_CHECK_FOR_APP_UPDATE=false OUT TRIVY_DB_DIR
[ -d "$OUT/tools" ] || "$ROOT/deploy/scripts/export-scanners.sh" "$OUT/tools"
if [ $# = 0 ]; then
  # Bibliothèques installées : paquets touchés par des failles réelles, tirés de la base, posés dans une image Debian et une Alpine.
  [ -d "$OUT/locks" ] || (cd "$ROOT/spikes/m0/recalcul" && go run . gen "$TRIVY_DB_DIR/db/trivy.db" "$OUT/locks")
  python3 "$ROOT/scripts/qualify-tree.py" "$OUT/locks" "$OUT/tree"
  cp "$OUT"/tools/{trivy,syft,gitleaks} "$OUT/tree/opt/" 2>/dev/null || { mkdir -p "$OUT/tree/opt"; cp "$OUT"/tools/{trivy,syft,gitleaks} "$OUT/tree/opt/"; }
  for base in php:8.4-cli node:22-alpine; do printf 'FROM %s\nCOPY . /\n' "$base" | docker build -q -f - -t "synthetic/qualify:${base//[:.]/-}" "$OUT/tree"; done
  set -- php:8.4-cli postgres:18-trixie composer:2 node:22-alpine synthetic/qualify:php-8-4-cli synthetic/qualify:node-22-alpine
fi
one() {
  n=$(tr '/:' '__' <<<"$1")
  c=(--cache-dir "$TRIVY_DB_DIR" --cache-backend memory --skip-db-update --skip-java-db-update --offline-scan --skip-version-check --disable-telemetry --quiet --image-src docker)
  "$OUT/tools/trivy" image "${c[@]}" --scanners vuln --list-all-pkgs --format json -o "$OUT/r/$n.direct.json" "$1"
  "$OUT/tools/trivy" image "${c[@]}" --scanners vuln --format cyclonedx -o "$OUT/r/$n.trivy.json" "$1"
  "$OUT/tools/syft" -q "docker:$1" -o cyclonedx-json@1.6 > "$OUT/r/$n.syft.json"
}
export -f one
printf '%s\n' "$@" | xargs -P3 -I{} bash -c 'one "$1"' _ {}
cd "$ROOT/agent" && GUARDIAN_QUALIFY=$OUT/r TRIVY=$OUT/tools/trivy go test -count=1 -v -run TestQualification ./internal/scan | grep -v '^=== \|PASS'
