#!/usr/bin/env bash
# Proposé, vérifié, fusionné, déployé : quatre faits, quatre sources. etat.sh <branche> <paquet> <verdict.json>
set -euo pipefail; b=$1 pkg=$2; ID=$(node -pe "require('$W/projet.json').id")
g() { curl -fsS --noproxy '*' --cacert "$GITLAB_CA" -H "PRIVATE-TOKEN: $(cat "$W/lecture.token")" "$GITLAB_URL/api/v4/projects/$ID$1"; }
p() { node -pe "const d=JSON.parse(require('fs').readFileSync(0));$1"; }
vul() { local t; t=$(mktemp -d); g "/repository/files/package-lock.json/raw?ref=$1" > "$t/package-lock.json"; "$TRIVY" fs --scanners vuln --cache-dir "$TRIVY_DB" --cache-backend memory --skip-db-update --skip-java-db-update --offline-scan --skip-version-check --disable-telemetry -q --format json "$t" | p "(d.Results||[]).flatMap(r=>r.Vulnerabilities||[]).filter(v=>v.PkgName=='$pkg').length+' faille(s) connue(s) de $pkg'"; rm -rf "$t"; }
m=$(g "/merge_requests?source_branch=$b&state=all"); sha=$(p 'd[0].sha' <<<"$m")
echo "proposé   : ${sha:0:10}, $(vul "$sha")"
echo "vérifié   : $(node -pe "const v=JSON.parse(require('fs').readFileSync('$3'));v.verdict+' ('+v.niveau+')'" 2>/dev/null || echo 'aucune preuve')"
merged=$(p 'd[0].merge_commit_sha||d[0].squash_commit_sha||""' <<<"$m"); echo "fusionné  : ${merged:0:10}${merged:+, $(vul "$merged")}"
dep=$(g "/deployments?environment=production&status=success&order_by=id&sort=desc" | p 'd[0]?d[0].sha:""')
if [ -z "$dep" ]; then echo "déployé   : INCONNU, aucune déclaration"; else echo "déployé   : ${dep:0:10}, $(vul "$dep")"; fi
if [ -n "$dep" ] && [[ $(vul "$dep") == 0* ]]; then echo "→ exposition de la production : REFERMÉE"; else echo "→ exposition de la production : TOUJOURS OUVERTE"; fi
