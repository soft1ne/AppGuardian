#!/usr/bin/env bash
# Compare la version déclarée en production au verrou réellement présent dans le conteneur en service. observer.sh <conteneur>
set -euo pipefail; ID=$(node -pe "require('$W/projet.json').id")
g() { curl -fsS --noproxy '*' --cacert "$GITLAB_CA" -H "PRIVATE-TOKEN: $(cat "$W/lecture.token")" "$GITLAB_URL/api/v4/projects/$ID$1"; }
dep=$(g "/deployments?environment=production&status=success&order_by=id&sort=desc" | node -pe 'JSON.parse(require("fs").readFileSync(0))[0].sha')
want=$(g "/repository/files/package-lock.json/raw?ref=$dep" | sha256sum | cut -d' ' -f1); got=$(docker exec "$1" sha256sum package-lock.json | cut -d' ' -f1)
echo "déclaré ${dep:0:10}, verrou ${want:0:10} ; observé ${got:0:10} → $([ "$want" = "$got" ] && echo 'CONCORDANT : correction réellement en service' || echo 'DIVERGENCE : la déclaration est fausse, exposition maintenue')"
