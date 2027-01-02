#!/bin/sh
# Refuse de démarrer une base vide à côté de celle d'une installation créée sous l'ancien nom (ADR-045).
set -eu
project=${COMPOSE_PROJECT_NAME:-pereniq}
has() { docker volume inspect "$1" >/dev/null 2>&1; }
if [ "$project" != guardian ] && has guardian_db && ! has "${project}_db"; then
  cat >&2 <<TXT
Arrêt : cette machine porte une installation créée sous l'ancien nom (volume guardian_db).
Démarrer maintenant créerait une base VIDE à côté. Pour garder vos données, conservez le nom de projet :

  export COMPOSE_PROJECT_NAME=guardian

Voir docs/runbooks/changement-de-nom.md.
TXT
  exit 1
fi
