#!/usr/bin/env bash
# Vérifie versions.lock : aucune image sans digest, aucun « latest », amd64+arm64 (avec --online),
# et aucun Dockerfile/compose ne contenant d'image non épinglée.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
while IFS='=' read -r k v; do
  [[ $k =~ _IMAGE$ ]] || continue
  [[ $v =~ ^[^@]+:[^@]+@sha256:[0-9a-f]{64}$ && $v != *:latest@* ]] || { echo "non épinglée : $k=$v"; fail=1; }
  if [[ ${1:-} == --online ]]; then
    { p=$(docker buildx imagetools inspect "$v" --format '{{range .Manifest.Manifests}}{{.Platform.OS}}/{{.Platform.Architecture}} {{end}}')
      for a in linux/amd64 linux/arm64; do [[ $p == *$a* ]] || echo "$k : $a absent"; done; } &
  fi
done < versions.lock
wait
if grep -rnE '^\s*(FROM|image:)\s' deploy 2>/dev/null | grep -vE '\$\{?[A-Z_]+|FROM (base|vendor|build|scratch|[a-z-]+) AS|FROM (base|vendor|build|scratch|ext)\b|image: appguardian/[a-z]+:demo$'; then
  echo "image littérale non issue de versions.lock"; fail=1
fi
. ./versions.lock
for t in TRIVY SYFT GITLEAKS; do
  v=${t}_VERSION; grep -A1 "\"${t,,}\": {" agent/internal/sandbox/launcher/tools.json | grep -q "\"version\": \"${!v}\"" || { echo "tools.json : version de ${t,,} différente de versions.lock"; fail=1; }
done
[[ $fail == 0 ]] && echo "versions.lock : OK"
exit $fail
