#!/bin/sh
# Crée les secrets manquants, aléatoires. N'écrase jamais un secret existant. Usage : init-secrets.sh [RÉPERTOIRE]
set -eu
dir=${1:-$(dirname "$0")/../secrets}
umask 077
mkdir -p "$dir"; chmod 0700 "$dir"
new() {
  [ -s "$dir/$1" ] && return 0
  printf '%s' "$2" > "$dir/$1.tmp"
  # Lisible par l'UID du conteneur ; sur l'hôte, le répertoire 0700 protège les fichiers.
  chmod 0444 "$dir/$1.tmp"; mv "$dir/$1.tmp" "$dir/$1"; echo "créé : $1"
}
new app_key "base64:$(openssl rand -base64 32)"
for s in db_bootstrap_password db_migrator_password db_app_password redis_password; do new "$s" "$(openssl rand -hex 32)"; done
