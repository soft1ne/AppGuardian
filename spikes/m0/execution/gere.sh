#!/usr/bin/env bash
# Mode géré minimal : construction sous gVisor avec le seul relais de registres, puis exécution sans aucun réseau externe.
# gere.sh explorer|jouer <sources> <suite ou sortie des propositions> <preuve> <sujet JSON>
set -euo pipefail
mode=$1 src=$2 suite=$3 out=${4:-} subject=${5:-}; here=$(cd "$(dirname "$0")" && pwd); id=m0-$RANDOM$RANDOM; w=$(mktemp -d); net=$id
trap 'docker rm -f "$id-app" "$id-test" >/dev/null 2>&1 || true; docker network rm "$net" >/dev/null 2>&1 || true; rm -rf "$w"' EXIT
cp -r "$src" "$w/app"; mkdir "$w/out"; chown -R 65534:65534 "$w"; chmod 755 "$w"
if ! "$here/../resolveur/sandbox.sh" node:22-alpine "$w/app" sh -c 'npm ci --ignore-scripts && npm run build' > "$w/build.log" 2>&1; then
  echo "construction en échec"; tail -4 "$w/build.log"; [ -z "$out" ] || printf '{"schema":"validation-evidence.v0","sujet":%s,"construction":"échec","parcours":[]}' "$subject" > "$out"; exit 0
fi
docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$net" >/dev/null
safe=(--runtime=runsc-net --network "$net" --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534 --memory 1500m --pids-limit 512 --cpus 2 --tmpfs /tmp:mode=1777,size=512m -e HOME=/tmp)
docker run -d --name "$id-app" "${safe[@]}" -e DB_FILE=/tmp/notes.db -v "$w/app:/w:ro" -w /w node:22-alpine node server.js >/dev/null
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$id-app")
# Les parcours vivent dans un autre conteneur : l'application ne peut ni les lire ni écrire le résultat.
cp "$here"/*.mjs "$w/out/"; [ "$mode" = explorer ] || cp "$suite" "$w/out/suite.json"
if [ "$mode" = explorer ]; then cmd=(explorer.mjs "http://$ip:3000" /out/propositions.json); else cmd=(parcours.mjs "http://$ip:3000" suite.json /out/preuve.json "$subject"); fi
chown -R 65534:65534 "$w/out"
docker run --name "$id-test" "${safe[@]}" -v "$w/out:/out" -w /out --entrypoint sh m0-tests -c "for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do node -e \"fetch('http://$ip:3000').then(()=>0,()=>process.exit(1))\" && break; sleep 0.5; done; exec timeout 90 node \"\$@\"" sh "${cmd[@]}"
if [ "$mode" = explorer ]; then cp "$w/out/propositions.json" "$suite"; else cp "$w/out/preuve.json" "$out"; fi
