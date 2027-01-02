#!/bin/sh
# Prouve que les images de production n'embarquent ni handler factice, ni tests, ni secret (ADR-020).
set -eu
cd "$(dirname "$0")/../.."
server=${1:-appguardian/server:local} agent=${2:-appguardian/agent:local} demo=appguardian/server:demo publisher=${3:-appguardian/publisher:local}
fail() { echo "ÉCHEC : $1" >&2; exit 1; }
files() { docker run --rm --entrypoint sh "$1" -c 'find /app/app /app/database /app/tests -path "*Development*" -o -path "*seeders*" -o -path "/app/tests*" 2>/dev/null; grep -l "DiagnosticPing" /app/vendor/composer/autoload_classmap.php || true'; }
[ -z "$(files "$server")" ] || fail "code de développement dans l'image serveur"
if docker image inspect "$demo" >/dev/null 2>&1; then [ -n "$(files "$demo")" ] || fail "témoin : la recherche ne détecte rien dans l'image de démonstration"; fi
out=$(docker run --rm -e APP_ENV=local -e GUARDIAN_DEVELOPMENT_JOB_TYPES=true -e APP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= "$server" \
  php -r 'require "/app/vendor/autoload.php"; $a = require "/app/bootstrap/app.php"; $a->make(Illuminate\Contracts\Console\Kernel::class)->bootstrap(); echo $a->make(App\Domain\Jobs\JobTypeRegistry::class)->get("diagnostic.ping") === null ? "absent" : "present";')
[ "$out" = absent ] || fail "diagnostic.ping activable dans l'image serveur : $out"
[ "$(docker run --rm --entrypoint id "$server" -u)" = 10001 ] || fail "serveur exécuté en root"
[ "$(docker image inspect -f '{{.Config.User}}' "$agent")" = 10001:10001 ] || fail "agent exécuté en root"
[ "$(docker image inspect -f '{{.Config.User}}' "$publisher")" = 10001:10001 ] || fail "publicateur exécuté en root"
# Séparation des programmes : ce qui lit n'embarque pas ce qui écrit (ADR-036). Images sans shell : on lit la liste des fichiers.
programs() { id=$(docker create "$1" x); docker export "$id" | tar -t | grep '^usr/local/bin/.' | sort | tr '\n' ' '; docker rm "$id" >/dev/null; }
[ "$(programs "$agent")" = "usr/local/bin/guardian-agent usr/local/bin/guardian-cli " ] || fail "programmes inattendus dans l'image de l'agent"
[ "$(programs "$publisher")" = "usr/local/bin/guardian-publisher " ] || fail "programmes inattendus dans l'image du publicateur"
# L'agent de production refuse la mission factice et HTTP.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT; chmod 0755 "$tmp"
printf 'server_url: https://x.example\nagent_name: x\ntoken_file: /t\nsecurity: {allowed_job_types: [diagnostic.ping]}\n' > "$tmp/ok.yaml"
printf 'server_url: http://x.example\nallow_insecure_http: true\nagent_name: x\ntoken_file: /t\n' > "$tmp/http.yaml"
node -e 'const c=JSON.parse(require("fs").readFileSync("contracts/fixtures/schema-cases.json")).cases.find((c)=>c.valid&&c.document.type==="diagnostic.ping");process.stdout.write(JSON.stringify(c.document))' > "$tmp/job.json"
chmod 0644 "$tmp"/*
cli() { docker run --rm --network none -v "$tmp:/w:ro" --entrypoint /usr/local/bin/guardian-cli "$agent" "$@" 2>&1; }
cli check-job --config /w/ok.yaml /w/job.json | grep -q acceptable || fail "témoin : mission de test invalide"
if r=$(cli run-job --config /w/ok.yaml /w/job.json); then fail "handler factice présent dans l'agent de production"; fi
echo "$r" | grep -q "aucun handler" || fail "refus inattendu : $r"
if cli check-config --config /w/http.yaml >/dev/null; then fail "HTTP accepté par l'agent de production"; fi
echo "images de production conformes"
