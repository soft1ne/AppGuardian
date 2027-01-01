#!/bin/sh
# sandbox.sh image dossier commande… : gVisor, réseau isolé où seul le relais existe, aucun secret, ressources bornées.
img=$1; dir=$2; shift 2
exec docker run --rm --runtime=runsc-net --network m0-iso --add-host m0-relay:$(docker inspect -f '{{(index .NetworkSettings.Networks "m0-iso").IPAddress}}' m0-relay) --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 \
  --memory 1g --pids-limit 256 --cpus 2 --tmpfs /tmp:mode=1777,size=512m -e HOME=/tmp -e NO_COLOR=1 \
  -e npm_config_registry=http://m0-relay:8080/npm/ -e npm_config_cache=/tmp/npm -e npm_config_audit=false -e npm_config_fund=false -e npm_config_update_notifier=false \
  -e COMPOSER_HOME=/tmp/composer -e COMPOSER_CACHE_DIR=/tmp/composer-cache -v "$dir:/w" -w /w --entrypoint timeout "$img" 90 "$@"
