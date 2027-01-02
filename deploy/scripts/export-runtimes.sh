#!/usr/bin/env bash
# Extrait le strict nécessaire de npm et de Composer pour le résolveur (ADR-035) : ni shell, ni git, ni outil système.
# Aucun conteneur n'est démarré. Le lanceur vérifie ensuite l'empreinte de chaque arbre. Usage : export-runtimes.sh DOSSIER [amd64|arm64]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd); OUT=${1:?dossier de sortie requis}; ARCH=${2:-$(docker version --format '{{.Server.Arch}}')}
. "$ROOT/versions.lock"
extract() { # nom image chemin…
  local id dir="$OUT/$1" tar="$OUT/.$1.tar" image=$2; shift 2
  [ ! -e "$dir" ] || { echo "$dir existe déjà" >&2; exit 1; }
  mkdir -p "$dir"/{guardian,input,relay,proc,tmp,dev,sys,etc}
  id=$(docker create --platform "linux/$ARCH" "$image" x)
  docker export "$id" --output "$tar"; docker rm "$id" >/dev/null
  tar -C "$dir" --no-same-owner --wildcards --no-wildcards-match-slash -xf "$tar" 'lib/*.so*' 'usr/lib/*.so*' "$@"; rm "$tar"
  chown -hR 0:0 "$dir"; chmod -R u=rwX,go=rX "$dir"
}
extract npm "$NODE_IMAGE" usr/local/bin/node usr/local/lib/node_modules/npm
extract composer "$COMPOSER_IMAGE" usr/local/bin/php usr/bin/composer usr/local/lib/php/extensions usr/local/etc/php/conf.d
