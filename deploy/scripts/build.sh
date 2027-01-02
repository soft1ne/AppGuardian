#!/bin/sh
# Construit les images en parallèle depuis versions.lock. Usage : build.sh prod|demo
set -eu
cd "$(dirname "$0")/../.."; . ./versions.lock
target=${1:-prod}
# PROXY_CA_FILE : AC d'un proxy d'entreprise, utilisée pendant la construction seulement.
ca=${PROXY_CA_FILE:-/dev/null}; net=${BUILD_NETWORK:-default}
build() { file=$1; shift; docker build -q --network "$net" --secret "id=proxy_ca,src=$ca" --build-arg HTTPS_PROXY --build-arg HTTP_PROXY --build-arg NO_PROXY -f "deploy/images/$file.Dockerfile" "$@" .; }
version=${GUARDIAN_VERSION:-0.0.0-dev}
[ "$target" = prod ] && { tag=local; tags=; } || { tag=demo; tags=devhandlers; }
pids=
build server --target "$target" -t "appguardian/server:$tag" --build-arg FRANKENPHP_IMAGE="$FRANKENPHP_IMAGE" --build-arg COMPOSER_IMAGE="$COMPOSER_IMAGE" --build-arg LIBPQ_IMAGE="$LIBPQ_IMAGE" --build-arg POSTGRES_IMAGE="$POSTGRES_IMAGE" & pids="$pids $!"
build web -t appguardian/web:local --build-arg NODE_IMAGE="$NODE_IMAGE" --build-arg NGINX_IMAGE="$NGINX_IMAGE" & pids="$pids $!"
for program in agent publisher; do
  build agent --target "$program" -t "appguardian/$program:$tag" --build-arg GOLANG_IMAGE="$GOLANG_IMAGE" --build-arg TAGS="$tags" --build-arg VERSION="$version" & pids="$pids $!"
done
for p in $pids; do wait "$p"; done
