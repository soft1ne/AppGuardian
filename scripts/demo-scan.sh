#!/usr/bin/env bash
# Démonstrations avec scanners réels dans gVisor. Root, RUNSC et TRIVY_DB_DIR requis (voir test-sandbox.sh).
# scan : analyse d'un dépôt (phase 3). maintenance : plan de maintenance, CI, veille (M1). remediation : corrections npm et Composer (M2).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd); DEMO=${1:-scan}; shift || true
[ -f "$ROOT/tests/e2e/$DEMO.mjs" ] || { echo "démonstration inconnue : $DEMO" >&2; exit 1; }
: "${RUNSC:?chemin de runsc requis}" "${TRIVY_DB_DIR:?cache Trivy requis}"
[ "$(id -u)" = 0 ] || { echo "root requis : gVisor crée des espaces de noms et des cgroups" >&2; exit 1; }
W=$(mktemp -d /tmp/guardian-demo-XXXXXX)
trap 'rm -rf "$W"' EXIT
chmod 755 "$W"
"$ROOT/deploy/scripts/export-scanners.sh" "$W/tools"
cp -rL --no-preserve=ownership "$(dirname "$RUNSC")" "$W/gvisor"; cp -rL --no-preserve=ownership "$TRIVY_DB_DIR" "$W/trivy"; chmod -R go=u-w "$W/gvisor" "$W/trivy"
mkdir -p "$W/empty/db" # base absente : panne réelle de Trivy
(cd "$ROOT/agent" && CGO_ENABLED=0 go build -o "$W/guardian-sandbox" ./cmd/guardian-sandbox)
if [ "$DEMO" = maintenance ]; then
  # Deux bundles signés par une clé jetable. Le premier vient de la même base réelle, privée des failles de lodash : elles « paraissent » avec le second.
  (cd "$ROOT/agent" && CGO_ENABLED=0 go build -o "$W/guardian-bundle" ./cmd/guardian-bundle)
  mkdir -p "$W/hier/db" "$W/installee/db" "$W/bundles"; cp "$W"/trivy/db/{trivy.db,metadata.json} "$W/hier/db/"
  (cd "$ROOT/spikes/m0/recalcul" && go run . forget "$W/hier/db/trivy.db" lodash)
  python3 - "$W/hier/db/metadata.json" <<'PY'
import datetime, json, re, sys
d = json.load(open(sys.argv[1])); at = datetime.datetime.fromisoformat(re.sub(r"\..*|Z$", "", d["UpdatedAt"])) - datetime.timedelta(days=1)
d["UpdatedAt"] = at.isoformat() + "Z"; json.dump(d, open(sys.argv[1], "w"))
PY
  # Les dates de fin de support sont réelles ; seule la date de relevé est remplacée, pour que l'essai reste rejouable.
  python3 - "$ROOT/tests/fixtures/fins-de-support/catalogue.json" "$W/bundles/catalogue.json" <<'PY'
import datetime, json, sys
d = json.load(open(sys.argv[1])); d["updated_at"] = datetime.date.today().isoformat() + "T00:00:00Z"; json.dump(d, open(sys.argv[2], "w"))
PY
  "$W/guardian-bundle" keygen --key-id synthetic --private "$W/bundles/key" > "$W/bundles/keys.json"
  n=0; for db in hier trivy; do n=$((n + 1)); "$W/guardian-bundle" build --key-id synthetic --private "$W/bundles/key" --sequence $n --catalogue "$W/bundles/catalogue.json" --trivy-db "$W/$db/db" --out "$W/bundles/$n.tar" & done; wait
  rm -rf "$W/hier" "$W/trivy"; chmod 755 "$W/bundles"; chmod 644 "$W"/bundles/*.{json,tar}
fi
if [ "$DEMO" = remediation ]; then
  "$ROOT/deploy/scripts/export-runtimes.sh" "$W/runtimes"
  (cd "$ROOT/agent" && CGO_ENABLED=0 go build -o "$W/guardian-relay" ./cmd/guardian-relay)
  # Miroir interne : vrais documents des registres publics, pris maintenant ; la démonstration n'a ensuite plus accès à Internet.
  mkdir -p "$W/mirror"; get() { curl -fsSL --retry 3 --create-dirs -o "$W/mirror/$1" "$2"; }
  for p in lodash mkdirp minimist; do get "npm/$p" "https://registry.npmjs.org/$p" & done
  for p in guzzlehttp/{guzzle,promises,psr7} psr/{http-client,http-factory,http-message} ralouphie/getallheaders symfony/{deprecation-contracts,polyfill-ctype,polyfill-mbstring,polyfill-php80,polyfill-php81} twig/twig; do get "composer/p2/$p.json" "https://repo.packagist.org/p2/$p.json" & done
  wait; [ "$(find "$W/mirror" -type f | wc -l)" = 16 ] || { echo "miroir incomplet" >&2; exit 1; }
fi
cd "$ROOT/tests/e2e"; GUARDIAN_DEMO_DIR=$W GUARDIAN_DEMO_RUNSC=$W/gvisor/$(basename "$RUNSC") node "$DEMO.mjs" "$@"
