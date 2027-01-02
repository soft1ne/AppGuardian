#!/usr/bin/env bash
# comparer.sh <suite validée> <base> <candidat> <dossier de preuves> : mode géré, avant et après en parallèle, puis verdict commun.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); suite=$1 base=$2 cand=$3 out=$4; mkdir -p "$out"
sha() { sha256sum "$1" | cut -d' ' -f1; }
# Sans Git : l'empreinte du contenu tient lieu de commit.
subject() { printf '{"commit":"%s","verrou":"%s"}' "$(cd "$1" && find . -type f -not -path './node_modules/*' | sort | xargs sha256sum | sha256sum | cut -c1-40)" "$(sha "$1/package-lock.json")"; }
b=$(subject "$base") c=$(subject "$cand"); id=$(printf '%s%s%s' "$b" "$c" "$(sha "$suite")" | sha256sum | cut -c1-16)
printf '{"schema":"validation-request.v0","id":"%s","base":%s,"candidat":%s,"suite":"sha256:%s"}' "$id" "$b" "$c" "$(sha "$suite")" > "$out/demande.json"
"$here/gere.sh" jouer "$base" "$suite" "$out/base.json" "$b" > "$out/base.log" 2>&1 & p=$!
"$here/gere.sh" jouer "$cand" "$suite" "$out/candidat.json" "$c" > "$out/candidat.log" 2>&1 || true; wait $p || true
for f in base candidat; do [ ! -f "$out/$f.json" ] || node -e 'const f=require("fs"),[p,i]=process.argv.slice(1),e=JSON.parse(f.readFileSync(p));e.demande=i;e.executeur={mode:"géré",niveau:"observé par AppGuardian",isolation:"gVisor"};f.writeFileSync(p,JSON.stringify(e,null,1))' "$out/$f.json" "$id"; done
echo "— avant"; cat "$out/base.log"; echo "— après"; cat "$out/candidat.log"
node "$here/juge.mjs" "$out/demande.json" "$out/base.json" "$out/candidat.json"
