#!/usr/bin/env bash
# Installation neuve avec les images de PRODUCTION : secrets, rôles, migrations, bootstrap du premier compte.
set -euo pipefail
cd "$(dirname "$0")/../.."; set -a; . ./versions.lock; set +a
dir=$(mktemp -d); export GUARDIAN_SECRETS_DIR=$dir/secrets GUARDIAN_BIND=127.0.0.1:18081 GUARDIAN_INSTALLATION=install-test
dc() { docker compose -p guardian-install -f deploy/compose.yaml "$@"; }
trap 'dc down -v -t 2 >/dev/null 2>&1; rm -rf "$dir"' EXIT
fail() { echo "ÉCHEC : $1" >&2; dc logs --tail 20 >&2; exit 1; }
deploy/scripts/init-secrets.sh "$GUARDIAN_SECRETS_DIR" >/dev/null
before=$(cat "$GUARDIAN_SECRETS_DIR"/* | sha256sum)
deploy/scripts/init-secrets.sh "$GUARDIAN_SECRETS_DIR"
[ "$before" = "$(cat "$GUARDIAN_SECRETS_DIR"/* | sha256sum)" ] || fail "secret existant écrasé"
dc up -d --wait --wait-timeout 120 >/dev/null 2>&1 || fail "démarrage"
echo "OK pile de production démarrée"
pw="SYNTHETIC-$(openssl rand -hex 8)"
boot() { printf '%s\n' admin@install.example siege Siège "$pw" "$pw" | dc exec -T api php artisan guardian:bootstrap-admin 2>&1; }
out=$(boot) || fail "bootstrap : $out"
case $out in *"$pw"*) fail "mot de passe affiché" ;; esac
boot >/dev/null && fail "second bootstrap accepté"; echo "OK premier compte créé, second refusé"
dc run --rm migrate >/dev/null 2>&1 || fail "migration non rejouable"; echo "OK migration rejouable"
dc exec -T api php artisan guardian:dev:ping a b >/dev/null 2>&1 && fail "commande de développement présente"
jar=$dir/jar; base=http://127.0.0.1:18081
curl -fsS -c "$jar" "$base/api/v1/auth/csrf" -o /dev/null
# Cookies Secure : curl ne les renvoie pas en HTTP, on prouve ici l'attribut puis on les présente explicitement.
grep -i session "$jar" | awk '$4 != "TRUE" {exit 1}' || fail "cookie de session sans attribut Secure"
cookies=$(awk 'NF>=7 {sub(/^#HttpOnly_/, ""); printf "%s=%s; ", $6, $7}' "$jar")
xsrf=$(awk '$6 == "XSRF-TOKEN" {print $7}' "$jar" | sed 's/%3D/=/g')
code=$(curl -sS -o "$dir/login" -w '%{http_code}' -H "Cookie: $cookies" -H "X-XSRF-TOKEN: $xsrf" -H 'Content-Type: application/json' -H 'Accept: application/json' -d "{\"email\":\"admin@install.example\",\"password\":\"$pw\"}" "$base/api/v1/auth/login")
[ "$code" = 200 ] && grep -q '"role":"owner"' "$dir/login" || fail "connexion : $code"
echo "OK connexion du propriétaire, cookie Secure"
for m in $(dc exec -T api env | grep -iE '^(DB_|REDIS_|APP_KEY|.*PASSWORD)' | grep -v _FILE= | grep -iE 'PASSWORD|APP_KEY' || true); do fail "secret en variable d'environnement"; done
echo "OK aucun secret en clair dans l'environnement"
