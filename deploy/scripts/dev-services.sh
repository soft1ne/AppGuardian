#!/usr/bin/env bash
# PostgreSQL et Valkey jetables pour le développement et les tests (boucle locale uniquement).
# Mots de passe aléatoires, conservés dans .cache/dev-services.env. Usage : dev-services.sh up|down
set -euo pipefail
cd "$(dirname "$0")/../.."; . ./versions.lock; DIR=$PWD/.cache/dev-services
case "${1:-up}" in
  down) docker rm -fv guardian-dev-db guardian-dev-redis >/dev/null 2>&1 || true; exit 0 ;;
  up) ;;
  *) echo "usage : $0 up|down" >&2; exit 64 ;;
esac
umask 077; mkdir -p "$DIR"
for s in bootstrap migrator app redis; do [ -s "$DIR/$s" ] || openssl rand -hex 24 > "$DIR/$s"; done
if [ -z "$(docker ps -q -f name=^guardian-dev-db$)" ]; then
  docker rm -fv guardian-dev-db >/dev/null 2>&1 || true
  docker run -d --name guardian-dev-db -p 127.0.0.1:55432:5432 --tmpfs /var/lib/postgresql \
    -e POSTGRES_USER=guardian_bootstrap -e POSTGRES_DB=guardian -e POSTGRES_PASSWORD="$(cat "$DIR/bootstrap")" \
    "$POSTGRES_IMAGE" -c fsync=off -c synchronous_commit=off >/dev/null
fi
if [ -z "$(docker ps -q -f name=^guardian-dev-redis$)" ]; then
  docker rm -fv guardian-dev-redis >/dev/null 2>&1 || true
  docker run -d --name guardian-dev-redis -p 127.0.0.1:56379:6379 "$VALKEY_IMAGE" \
    valkey-server --save '' --requirepass "$(cat "$DIR/redis")" >/dev/null
fi
for _ in $(seq 60); do docker exec guardian-dev-db pg_isready -q -h 127.0.0.1 -U guardian_bootstrap -d guardian && break; sleep 0.5; done
for db in guardian guardian_test; do
  docker exec guardian-dev-db psql -qtAX -U guardian_bootstrap -d guardian -c "SELECT 1 FROM pg_database WHERE datname='$db'" | grep -q 1 \
    || docker exec guardian-dev-db createdb -U guardian_bootstrap "$db"
  for s in migrator app; do docker exec -i guardian-dev-db sh -c "umask 077; cat > /tmp/$s" < "$DIR/$s"; done
  docker exec -i -e POSTGRES_DB="$db" -e MIGRATOR_PASSWORD_FILE=/tmp/migrator -e APP_PASSWORD_FILE=/tmp/app guardian-dev-db sh < deploy/scripts/bootstrap-roles.sh >/dev/null
done
cat > .cache/dev-services.env <<EOF
DB_HOST=127.0.0.1
DB_PORT=55432
DB_PASSWORD=$(cat "$DIR/app")
GUARDIAN_MIGRATOR_PASSWORD=$(cat "$DIR/migrator")
GUARDIAN_BOOTSTRAP_PASSWORD=$(cat "$DIR/bootstrap")
REDIS_HOST=127.0.0.1
REDIS_PORT=56379
REDIS_PASSWORD=$(cat "$DIR/redis")
EOF
echo "services de développement prêts"
