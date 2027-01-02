#!/usr/bin/env bash
# Crée le projet d'essai sur le GitLab jetable, son runner et trois jetons distincts : lecture, publication, humain du laboratoire.
set -euo pipefail
: "${GITLAB_URL:?}" "${GITLAB_CA:?}" "${LAB_ROOT_TOKEN_FILE:?}" "${W:?}"; here=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cat "$LAB_ROOT_TOKEN_FILE"); field() { node -pe "JSON.parse(require('fs').readFileSync(0,'utf8')).$1"; }
api() { local m=$1 p=$2; shift 2; curl -fsS --noproxy '*' --cacert "$GITLAB_CA" -H "PRIVATE-TOKEN: $ROOT" -X "$m" "$GITLAB_URL/api/v4$p" "$@"; }
P=$(api POST /projects --form-string "name=atelier-$RANDOM" --form-string visibility=private); ID=$(field id <<<"$P"); PATH_=$(field path_with_namespace <<<"$P")
rm -rf "$W/repo"; cp -r "$here/../atelier" "$W/repo"; cd "$W/repo"; mkdir .appguardian; cp "$W/suite.json" "$here/../execution/parcours.mjs" .appguardian/; cp "$here/../execution/gitlab-ci.yml" .gitlab-ci.yml
git init -q -b main; git add -A; git -c user.name=SYNTHETIC -c user.email=s@example.invalid commit -qm 'SYNTHETIC : application'
umask 077; mkdir -p "$W/home"; printf 'machine %s login root password %s\n' "${GITLAB_URL#https://}" "$ROOT" > "$W/home/.netrc"
env -u HTTPS_PROXY -u https_proxy HOME="$W/home" GIT_SSL_CAINFO="$GITLAB_CA" git push -q "$GITLAB_URL/$PATH_.git" main
t() { api POST "/projects/$ID/access_tokens" --form-string "name=$1" --form-string "expires_at=$(date -u -d +5days +%F)" --form-string "access_level=$2" --form-string "scopes[]=$3" | field token > "$W/$1.token"; }
t lecture 20 read_api; t publication 30 write_repository
RT=$(api POST /user/runners --form-string runner_type=project_type --form-string "project_id=$ID" --form-string run_untagged=true | field token)
mkdir -p "$W/runner"; cat > "$W/runner/config.toml" <<Y
concurrent = 1
check_interval = 1
[[runners]]
  name = "labo"
  url = "$GITLAB_URL"
  token = "$RT"
  executor = "docker"
  tls-ca-file = "/etc/gitlab-runner/ca.pem"
  environment = ["npm_config_registry=http://m0-relay:8080/npm/"]
  [runners.docker]
    image = "m0-tests"
    helper_image = "gitlab/gitlab-runner-helper:x86_64-v19.7.0"
    pull_policy = "if-not-present"
    network_mode = "guardian-lab"
    extra_hosts = ["${GITLAB_URL#https://}:172.30.0.10"]
Y
cp "$GITLAB_CA" "$W/runner/ca.pem"
docker rm -f m0-runner >/dev/null 2>&1 || true
docker run -d --name m0-runner --label m0=1 --network guardian-lab --add-host "${GITLAB_URL#https://}:172.30.0.10" -v "$W/runner:/etc/gitlab-runner" -v /var/run/docker.sock:/var/run/docker.sock gitlab/gitlab-runner:alpine >/dev/null
printf '{"id":%s,"path":"%s","base":"%s"}\n' "$ID" "$PATH_" "$(git rev-parse HEAD)" | tee "$W/projet.json"
