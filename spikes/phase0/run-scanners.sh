#!/usr/bin/env bash
# Spike phase 0 (ADR-012, ADR-013) : scanners épinglés, hors ligne, sous gVisor, entrées hostiles.
# Prérequis : Docker avec le runtime « runsc » ; base Trivy déjà téléchargée dans $TRIVY_DB_DIR
#   (layout: $TRIVY_DB_DIR/db/{trivy.db,metadata.json}).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
set -a; . "$ROOT/versions.lock"; set +a
: "${TRIVY_DB_DIR:?chemin du cache Trivy requis}"
RUNTIME=${SANDBOX_RUNTIME:-runsc}
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
EVID=${EVIDENCE_DIR:-$ROOT/docs/spikes/evidence}; mkdir -p "$EVID"
IN=$WORK/input; mkdir -p "$IN" "$WORK"/out/{syft,trivy,gitleaks,img,sbom,nodb,probe}; chmod -R 0777 "$WORK/out"

cp -r "$ROOT/tests/fixtures/source-npm-composer/." "$IN/"
# Canary construit à l'exécution : jamais présent tel quel dans le dépôt.
CANARY="glpat-$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20 || true)"
printf 'TOKEN = "%s"\n' "$CANARY" > "$IN/config.py"
# Entrées hostiles : lien sortant, hook Git.
echo "HOST_SECRET_$RANDOM$RANDOM" > "$WORK/host-secret"; HOST_SECRET=$(cat "$WORK/host-secret")
ln -s "$WORK/host-secret" "$IN/escape-link"; ln -s /etc/passwd "$IN/escape-passwd"
mkdir -p "$IN/.git/hooks"; printf '#!/bin/sh\ntouch /output/HOOK_EXECUTED\n' > "$IN/.git/hooks/post-checkout"; chmod +x "$IN/.git/hooks/post-checkout"
chmod -R a+rX "$IN"; chmod 755 "$WORK"
python3 -I "$ROOT/spikes/phase0/make_oci_fixture.py" "$WORK/out/img" > "$EVID/oci-digests.txt"

sandbox() { # sandbox <outdir> <docker args...>
  local out=$1; shift
  timeout 110 docker run --rm --runtime="$RUNTIME" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges --user 65532:65532 --memory 3g --cpus 2 --pids-limit 256 \
    --tmpfs /tmp:rw,noexec,nosuid,size=256m -e HOME=/tmp \
    -v "$IN:/input/repository:ro" -v "$WORK/out/img:/input/image:ro" -v "$out:/output:rw" "$@"
}
fail=0; ok() { echo "PASS  $1"; }; ko() { echo "FAIL  $1"; fail=1; }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else ko "$d"; fi; }
jqpy() { python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if ($2) else 1)" "$1"; }

T=(--cache-dir /cache --cache-backend memory --skip-db-update --skip-java-db-update --offline-scan --skip-version-check --format json --quiet)
DB=(-v "$TRIVY_DB_DIR:/cache:ro")
sandbox "$WORK/out/syft" -e SYFT_CHECK_FOR_APP_UPDATE=false "$SYFT_IMAGE" -q dir:/input/repository -o cyclonedx-json=/output/sbom.json & p1=$!
sandbox "$WORK/out/gitleaks" "$GITLEAKS_IMAGE" dir /input/repository --redact=100 --report-format json --report-path /output/gitleaks.json --exit-code 0 --no-banner >"$WORK/gitleaks.log" 2>&1 & p2=$!
sandbox "$WORK/out/trivy" "${DB[@]}" "$TRIVY_IMAGE" fs --scanners vuln "${T[@]}" --output /output/fs.json /input/repository & p3=$!
rc=0; wait $p1 || rc=1; wait $p2 || rc=1; wait $p3 || rc=1; check "syft, gitleaks, trivy fs terminent sous $RUNTIME" test $rc = 0
cp "$WORK/out/syft/sbom.json" "$WORK/out/sbom/in.json"; chmod a+r "$WORK/out/sbom/in.json"
sandbox "$WORK/out/trivy" "${DB[@]}" "$TRIVY_IMAGE" image --scanners vuln "${T[@]}" --input /input/image/image-amd64 --output /output/image.json & p1=$!
sandbox "$WORK/out/sbom" "${DB[@]}" "$TRIVY_IMAGE" sbom "${T[@]}" --output /output/sbom-scan.json /output/in.json & p2=$!
sandbox "$WORK/out/syft" -e SYFT_CHECK_FOR_APP_UPDATE=false "$SYFT_IMAGE" -q oci-archive:/input/image/image-arm64.tar -o cyclonedx-json=/output/image-sbom.json & p3=$!
rc=0; wait $p1 || rc=1; wait $p2 || rc=1; wait $p3 || rc=1; check "trivy image, trivy sbom, syft oci-archive terminent" test $rc = 0

check "SBOM CycloneDX avec PURL npm et composer" jqpy "$WORK/out/syft/sbom.json" '{"pkg:npm/lodash@4.17.15","pkg:composer/guzzlehttp/guzzle@6.5.2"} <= {c.get("purl") for c in d["components"]}'
vulns='{v["PkgName"] for r in d.get("Results",[]) for v in r.get("Vulnerabilities",[])}'
check "Trivy fs trouve lodash et guzzle" jqpy "$WORK/out/trivy/fs.json" "{'lodash','guzzlehttp/guzzle'} <= $vulns"
check "Trivy image (OCI layout extrait) trouve des CVE OS" jqpy "$WORK/out/trivy/image.json" "len($vulns)>0"
check "Trivy sbom retrouve les mêmes paquets" jqpy "$WORK/out/sbom/sbom-scan.json" "{'lodash','guzzlehttp/guzzle'} <= $vulns"
check "Syft lit l'archive OCI arm64" jqpy "$WORK/out/syft/image-sbom.json" 'any(c["name"]=="openssl" for c in d["components"])'
check "Gitleaks détecte le canary" jqpy "$WORK/out/gitleaks/gitleaks.json" 'any(f["File"].endswith("config.py") for f in d)'
check "canary absent de toutes les sorties et journaux" bash -c "! grep -rqF '$CANARY' '$WORK/out' '$WORK/gitleaks.log'"
check "secret hôte (lien symbolique) absent des sorties" bash -c "! grep -rqF '$HOST_SECRET' '$WORK/out' '$WORK/gitleaks.log'"
check "aucun code client ni hook exécuté" bash -c "! find '$WORK' -name '*EXECUTED*' | grep -q ."

# Base absente : échec technique explicite, pas de rapport « propre ».
if sandbox "$WORK/out/nodb" "$TRIVY_IMAGE" fs --scanners vuln "${T[@]}" --output /output/fs.json /input/repository >"$WORK/nodb.log" 2>&1
then ko "Trivy sans base échoue"; else ok "Trivy sans base échoue (code non nul)"; fi
check "Trivy sans base ne produit aucun rapport" test ! -s "$WORK/out/nodb/fs.json"

# Sonde de confinement. La même sonde tourne aussi hors sandbox (contrôle positif).
PROBE='
  r() { if "$@" >/dev/null 2>&1; then echo "$N=POSSIBLE"; else echo "$N=refuse"; fi; }
  N=ecrire_rootfs r touch /etc/x; N=ecrire_input r touch /input/repository/x
  N=metadata_cloud r wget -T2 -qO- http://169.254.169.254/; N=dns r nslookup example.com
  N=internet_ip r wget -T2 -qO- http://1.1.1.1/; N=lien_hote r cat /input/repository/escape-link
  N=docker_sock r ls /var/run/docker.sock; N=mount r mount -t tmpfs none /mnt
  N=exec_tmp r sh -c "cp /bin/busybox /tmp/busybox && /tmp/busybox true"
  N=interface_reseau r sh -c "ip -o link | grep -qv LOOPBACK"
  echo "uid=$(id -u)"; echo "capeff=$(grep CapEff /proc/self/status | tr -d "\t " )"; uname -r'
sandbox "$WORK/out/probe" --entrypoint sh "$SPIKE_PROBE_IMAGE" -c "$PROBE" > "$EVID/sandbox-probe.txt"
docker run --rm --privileged -v "$WORK/host-secret:$WORK/host-secret:ro" -v "$IN:/input/repository" \
  --entrypoint sh "$SPIKE_PROBE_IMAGE" -c "mkdir -p /mnt; $PROBE" > "$WORK/control.txt"; rm -f "$IN/x"
check "contrôle positif : la sonde détecte un conteneur non confiné" test "$(grep -cE '^(ecrire_rootfs|ecrire_input|lien_hote|mount|exec_tmp|interface_reseau)=POSSIBLE' "$WORK/control.txt")" = 6
check "sonde : aucune évasion possible" bash -c "! grep -q POSSIBLE '$EVID/sandbox-probe.txt' && [ \$(grep -c =refuse '$EVID/sandbox-probe.txt') = 10 ]"
check "sonde : non-root sans capability" grep -q 'CapEff:0000000000000000' "$EVID/sandbox-probe.txt"
# Dépassement de ressources : tué, pas de blocage.
if sandbox "$WORK/out/probe" --memory 64m --memory-swap 64m --entrypoint sh "$SPIKE_PROBE_IMAGE" -c 'x=$(head -c 300000000 /dev/zero | tr "\0" a); echo survived' 2>/dev/null | grep -q survived
then ko "limite mémoire appliquée"; else ok "limite mémoire appliquée"; fi

python3 -I - "$WORK/out" "$TRIVY_DB_DIR/db/metadata.json" > "$EVID/scanner-summary.json" <<'PY'
import json, sys, pathlib
o = pathlib.Path(sys.argv[1]); load = lambda p: json.loads((o/p).read_text())
v = lambda d: sorted({f'{x["PkgName"]}@{x["InstalledVersion"]}:{x["VulnerabilityID"]}' for r in d.get("Results", []) for x in r.get("Vulnerabilities", [])})
s = load("syft/sbom.json")
print(json.dumps({"note": "SYNTHETIC fixture, base réelle", "trivy_db": json.load(open(sys.argv[2])),
 "sbom": {"bomFormat": s["bomFormat"], "specVersion": s["specVersion"], "components": len(s["components"])},
 "trivy_fs": v(load("trivy/fs.json")), "trivy_sbom": v(load("sbom/sbom-scan.json")), "trivy_image_amd64": v(load("trivy/image.json")),
 "trivy_fs_schema": load("trivy/fs.json")["SchemaVersion"],
 "gitleaks": [{k: f[k] for k in ("RuleID", "File", "StartLine", "Secret", "Match")} for f in load("gitleaks/gitleaks.json")]}, indent=1))
PY
exit $fail
