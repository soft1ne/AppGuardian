#!/usr/bin/env bash
# Peuple un GitLab CE jetable avec des dépôts SYNTHETIC, et écrit les jetons de l'essai dans LAB_DIR.
# Jamais sur une instance utilisée : le script crée des groupes et des jetons.
set -euo pipefail
shopt -s inherit_errexit
: "${GITLAB_URL:?}" "${GITLAB_CA:?}" "${LAB_ROOT_TOKEN_FILE:?}" "${LAB_DIR:?}"
umask 077
ROOT=$(cat "$LAB_ROOT_TOKEN_FILE")
api() { local method=$1 path=$2; shift 2; curl -fsS --noproxy '*' --cacert "$GITLAB_CA" -H "PRIVATE-TOKEN: $ROOT" -X "$method" "$GITLAB_URL/api/v4$path" "$@"; }
field() { node -pe "JSON.parse(require('fs').readFileSync(0,'utf8')).$1"; }
mkdir -p "$LAB_DIR/tokens"
EXPIRES=$(date -u -d '+10 days' +%F)
GROUP=$(api POST /groups --form-string "name=Equipe" --form-string "path=equipe-$RANDOM$RANDOM" --form-string visibility=private)
GID=$(field id <<<"$GROUP"); GPATH=$(field full_path <<<"$GROUP")

project() { # nom, dossier source → identifiant
  local id; id=$(api POST /projects --form-string "name=$1" --form-string "path=$1" --form-string "namespace_id=$GID" --form-string visibility=private --form-string default_branch=main | field id)
  (
    cd "$2"; export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0
    git init -q -b main 2>/dev/null || true
    git add -A -f
    [ -z "${SUBMODULE:-}" ] || git update-index --add --cacheinfo "160000,$(printf '1%.0s' {1..40}),modules/prive"
    git -c user.name=SYNTHETIC -c user.email=synthetic@example.invalid commit -q -m 'SYNTHETIC : état initial'
    git tag v1.0.0
    # Plus d'une page de branches (20 par défaut dans l'API).
    [ -z "${SUBMODULE:-}" ] || for i in $(seq 1 30); do git branch "lot/$i"; done
    printf 'machine %s login root password %s\n' "$(sed -E 's#https://([^:/]+).*#\1#' <<<"$GITLAB_URL")" "$ROOT" > "$LAB_DIR/netrc" # sans le port
    if [ -n "${SUBMODULE:-}" ]; then
      local lfs=(curl -fsS --noproxy '*' --cacert "$GITLAB_CA" -H 'Accept: application/vnd.git-lfs+json')
      local put; put=$("${lfs[@]}" --netrc-file "$LAB_DIR/netrc" -H 'Content-Type: application/vnd.git-lfs+json' --data "{\"operation\":\"upload\",\"objects\":[{\"oid\":\"$OID\",\"size\":1048576}]}" "$GITLAB_URL/$GPATH/$1.git/info/lfs/objects/batch")
      "${lfs[@]}" -H "Authorization: $(field 'objects[0].actions.upload.header.Authorization' <<<"$put")" -H 'Content-Type: application/octet-stream' -T "$LAB_DIR/objet" "$(field 'objects[0].actions.upload.href' <<<"$put")" >/dev/null
    fi
    env -u HTTPS_PROXY -u https_proxy HOME="$LAB_DIR/home" GIT_SSL_CAINFO="$GITLAB_CA" git push -q --no-verify "$GITLAB_URL/$GPATH/$1.git" "refs/heads/*" "refs/tags/*"
  )
  echo "$id"
}
mkdir -p "$LAB_DIR/home"; ln -sf ../netrc "$LAB_DIR/home/.netrc"

A=$(mktemp -d "$LAB_DIR/app.XXXX"); mkdir -p "$A/api" "$A/modules"
cat > "$A/package-lock.json" <<'J'
{"name":"synthetic-app","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"synthetic-app","version":"1.0.0","dependencies":{"lodash":"4.17.15"}},"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}
J
echo '{"name":"synthetic-app","version":"1.0.0","dependencies":{"lodash":"4.17.15"}}' > "$A/package.json"
echo '{"packages":[{"name":"guzzlehttp/psr7","version":"1.8.0","type":"library"}],"packages-dev":[]}' > "$A/api/composer.lock"
# GitLab refuse un pointeur LFS dont l'objet manque : l'objet est réellement téléversé.
head -c 1048576 /dev/zero > "$LAB_DIR/objet"; OID=$(sha256sum "$LAB_DIR/objet" | cut -d' ' -f1)
printf 'version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize 1048576\n' "$OID" > "$A/modele.bin"
echo '*.bin filter=lfs diff=lfs merge=lfs -text' > "$A/.gitattributes"
printf '[submodule "prive"]\n\tpath = modules/prive\n\turl = ../module-prive.git\n' > "$A/.gitmodules"
APP=$(SUBMODULE=1 project app "$A")
E=$(mktemp -d "$LAB_DIR/mini.XXXX"); echo SYNTHETIC > "$E/a.txt"
OTHER=$(project interdit "$E")
# Dépôt à corriger : vrais fichiers npm et Composer. Sa branche main est protégée, comme GitLab le fait par défaut.
C=$(mktemp -d "$LAB_DIR/fix.XXXX"); cp -r tests/fixtures/correction-npm-composer/. "$C/"
FIX=$(project correction "$C")

token() { # nom, niveau (20 = reporter, 10 = invité), droits…
  local args=(); local name=$1 level=$2; shift 2
  for s in "$@"; do args+=(--form-string "scopes[]=$s"); done
  api POST "/projects/${ON:-$APP}/access_tokens" --form-string "name=$name" --form-string "expires_at=$EXPIRES" --form-string "access_level=$level" "${args[@]}"
}
token lecture 20 read_api read_repository | field token > "$LAB_DIR/tokens/read"
token api-seule 20 read_api | field token > "$LAB_DIR/tokens/api-only"
token git-seul 20 read_repository | field token > "$LAB_DIR/tokens/git-only"
token invite 10 read_api read_repository | field token > "$LAB_DIR/tokens/guest"
token ecriture 30 api write_repository | field token > "$LAB_DIR/tokens/write"
# Agent : lecture. Publicateur : créer une branche et lire l'API, rien d'autre ; rôle Developer, qui ne peut pas écrire sur main.
ON=$FIX token agent 20 read_api read_repository | field token > "$LAB_DIR/tokens/fix-read"
ON=$FIX token publicateur 30 read_api write_repository | field token > "$LAB_DIR/tokens/fix-publish"
R=$(token revoque 20 read_api read_repository); field token <<<"$R" > "$LAB_DIR/tokens/revoked"
api DELETE "/projects/$APP/access_tokens/$(field id <<<"$R")" >/dev/null
# Plus d'une page de projets (100 par page), dont un dans un sous-groupe.
MANY=$(api POST /groups --form-string "name=Nombreux" --form-string "path=nombreux-$RANDOM$RANDOM" --form-string visibility=private)
MID=$(field id <<<"$MANY"); MPATH=$(field full_path <<<"$MANY")
SUB=$(api POST /groups --form-string "name=Sous" --form-string "path=sous" --form-string "parent_id=$MID" --form-string visibility=private | field id)
for i in $(seq 1 119); do api POST /projects --form-string "name=p$i" --form-string "namespace_id=$MID" >/dev/null & [ $((i % 6)) != 0 ] || wait; done; wait
api POST /projects --form-string "name=profond" --form-string "namespace_id=$SUB" >/dev/null
api POST "/groups/$MID/access_tokens" --form-string "name=decouverte" --form-string "expires_at=$EXPIRES" --form-string access_level=20 --form-string "scopes[]=read_api" | field token > "$LAB_DIR/tokens/group"
printf '{"fix":%s,"app":%s,"other":%s,"many":"%s","path":"%s","version":"%s"}\n' "$FIX" "$APP" "$OTHER" "$MPATH" "$GPATH" "$(api GET /version | field version)" > "$LAB_DIR/lab.json"
rm -f "$LAB_DIR/netrc"; cat "$LAB_DIR/lab.json"
