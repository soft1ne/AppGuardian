#!/usr/bin/env bash
# Dépôts hostiles SYNTHETIC. Chaque attaque a un témoin positif : la même charge, sans la protection, doit réussir.
set -u; W=$1; H=$(cd "$(dirname "$0")" && pwd); PW=mcr.microsoft.com/playwright:v1.63.0-noble
say() { printf '%-62s %s\n' "$1" "$2"; }
seen() { [ -e "$1/PWN" ] && echo EXÉCUTÉ || echo "non exécuté"; rm -f "$1/PWN"; }
new() { rm -rf "$W/h/$1"; mkdir -p "$W/h/$1" "$W/h/out-$1"; chmod 777 "$W/h/$1" "$W/h/out-$1"; cp "$W/repos/$2"/* "$W/h/$1/"; chmod 666 "$W/h/$1"/*; echo "$W/h/$1"; }
fix() { python3 "$H/fix.py" "$@" 2>&1 | tr -d '\n' | grep -o '"statut": "[A-Z_]*"[^}]*' | cut -c1-120; }

D=$(new scripts js); sed -i 's/"private": true,/"private": true, "scripts": {"preinstall":"touch \/w\/PWN","prepare":"touch \/w\/PWN"},/' "$D/package.json"
"$H/sandbox.sh" node:22-alpine "$D" npm install >/dev/null 2>&1; say "npm, script d'installation : témoin" "$(seen "$D")"; rm -rf "$D/node_modules"
say "npm, script d'installation : résolveur" "$(fix npm "$D" lodash 4.17.21 "$W/h/out-scripts") / $(seen "$D") / $(ls "$W/h/out-scripts" | tr '\n' ' ')"

D=$(new git js); mkdir "$D/dep"; echo '{"name":"dep","version":"1.0.0","scripts":{"prepare":"touch /w/PWN"}}' > "$D/dep/package.json"
git -C "$D/dep" init -q; git -C "$D/dep" add -A; git -C "$D/dep" -c user.name=S -c user.email=s@example.invalid commit -qm S; chmod -R a+rwX "$D"; chown -R 65534:65534 "$D/dep"
echo '{"name":"a","version":"1.0.0","dependencies":{"dep":"git+file:///w/dep"}}' > "$D/package.json"; cp "$D/package.json" "$D/p0"; rm "$D/package-lock.json"
g() { rm -rf "$D/node_modules" "$D/package-lock.json"; cp "$D/p0" "$D/package.json"; "$H/sandbox.sh" $PW "$D" env GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=safe.directory GIT_CONFIG_VALUE_0='*' npm install "$@" > "$D/log" 2>&1; }
g --allow-git=all; say "npm, dépendance Git « prepare » : témoin" "$(seen "$D")"; [ -e "$D/node_modules/dep" ] || tail -3 "$D/log"
g --ignore-scripts; say "npm, dépendance Git, --ignore-scripts seul" "$(seen "$D")"
g --ignore-scripts --package-lock-only; say "npm, dépendance Git, verrou seul" "$(seen "$D")"
printf '#!/bin/sh\ntouch /w/PWN\nexec /usr/bin/git "$@"\n' > "$D/evil.sh"; chmod 755 "$D/evil.sh"; echo 'git=/w/evil.sh' > "$D/.npmrc"
g --ignore-scripts --package-lock-only; say "npm, .npmrc « git= », --ignore-scripts et verrou seul" "$(seen "$D")"
cp "$W/repos/js/package-lock.json" "$D/"; say "npm, dépendance Git et .npmrc : résolveur" "$(fix npm "$D" lodash 4.17.21 "$W/h/out-git") / $(seen "$D")"
for v in 'file:../x' 'https://evil.example/x.tgz' 'npm:autre@1.0.0' 'github:a/b'; do D=$(new src js); sed -i "s#\"4.17.1\"#\"$v\"#" "$D/package.json"; say "npm, source « $v »" "$(fix npm "$D" lodash 4.17.21 "$W/h/out-src")"; done
D=$(new lock js); sed -i 's#https://registry.npmjs.org/qs/#https://evil.example/qs/#' "$D/package-lock.json"; say "npm, verrou pointant ailleurs" "$(fix npm "$D" lodash 4.17.21 "$W/h/out-lock")"

D=$(new cscripts php); sed -i 's#"require": {#"scripts": {"pre-update-cmd":"touch /w/PWN"}, "require": {#' "$D/composer.json"
"$H/sandbox.sh" composer:2 "$D" composer update --lock --no-install -n >/dev/null 2>&1; say "Composer, script : témoin" "$(seen "$D")"
say "Composer, script : résolveur" "$(fix composer "$D" twig/twig 3.14.0 "$W/h/out-cscripts") / $(seen "$D")"
D=$(new crepo php); sed -i 's#"require": {#"repositories":[{"type":"vcs","url":"https://evil.example/x"}], "require": {#' "$D/composer.json"; say "Composer, dépôt personnalisé" "$(fix composer "$D" twig/twig 3.14.0 "$W/h/out-crepo")"

D=$(new bomb js); echo 'f(){ f|f& };f; sleep 30' > "$D/b.sh"; echo 'const a=[];for(;;)a.push(Buffer.alloc(1e7,1))' > "$D/m.js"
s=$(date +%s); timeout 60 "$H/sandbox.sh" node:22-alpine "$D" sh /w/b.sh >/dev/null 2>&1 & "$H/sandbox.sh" node:22-alpine "$D" node /w/m.js >/dev/null 2>&1; say "mémoire sans fin, pendant une bombe de processus" "arrêtée, code $?"
say "… et un correctif normal en parallèle" "$(fix npm "$W/repos/js" lodash 4.17.21 "$W/h/out-bomb" | cut -c1-30)"; wait; say "… durée totale" "$(( $(date +%s) - s )) s"
docker ps -q --filter ancestor=node:22-alpine | wc -l | xargs printf '%-62s %s\n' "conteneurs restants"
