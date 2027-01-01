#!/usr/bin/env bash
# Extrait les scanners épinglés (versions.lock) de leurs images officielles. Aucun conteneur n'est démarré.
# Le lanceur vérifie ensuite chaque empreinte. Usage : export-scanners.sh DOSSIER [amd64|arm64]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); OUT=${1:?dossier de sortie requis}; ARCH=${2:-$(docker version --format '{{.Server.Arch}}')}
. "$ROOT/versions.lock"; mkdir -p "$OUT"
extract() {
  local id; id=$(docker create --platform "linux/$ARCH" "$2" x)
  docker cp -q "$id:$3" "$OUT/$1"; docker rm "$id" >/dev/null; chmod 0755 "$OUT/$1"
}
extract trivy "$TRIVY_IMAGE" /usr/local/bin/trivy
extract syft "$SYFT_IMAGE" /syft
extract gitleaks "$GITLEAKS_IMAGE" /usr/bin/gitleaks
