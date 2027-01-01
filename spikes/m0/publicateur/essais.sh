#!/usr/bin/env bash
# Publication réelle : droits minimaux, coupure, rejeu, concurrence, serveur compromis, révision changée.
set -u; here=$(cd "$(dirname "$0")" && pwd); P=$(node -pe "require('$W/projet.json').path") ID=$(node -pe "require('$W/projet.json').id") BASE=$(node -pe "require('$W/projet.json').base")
host=${GITLAB_URL#https://}
get() { curl -sS --noproxy '*' --cacert "$GITLAB_CA" -H "PRIVATE-TOKEN: $(cat "$W/${T:-lecture}.token")" "$GITLAB_URL/api/v4/projects/$ID$1"; }
mrs() { get "/merge_requests?state=all&source_branch=$1" | node -pe 'const l=JSON.parse(require("fs").readFileSync(0));l.length+" MR"+l.map(m=>` [!${m.iid} ${m.state} brouillon=${m.draft} auteur=${m.author.username.slice(0,14)}…]`).join("")'; }
printf '{"hote":"%s","ca":"%s","jeton":"%s","projets":{"%s":{"cible":"main"}}}' "$host" "$GITLAB_CA" "$W/publication.token" "$P" > "$W/politique.json"
ap() { # fichier, branche, correctif, clé=valeur…
  python3 - "$@" <<PY
import sys,json,hashlib,os
out,b,d=sys.argv[1:4]; f=['package-lock.json','package.json']
h=hashlib.sha256(b''.join(x.encode()+b'\0'+hashlib.sha256(open(os.path.join(d,x),'rb').read()).digest() for x in f)).hexdigest()
a=dict(projet="$P",cible='main',base="$BASE",branche=b,fichiers=f,empreinte=h,titre='Corriger '+b.split('/')[-1],date='2027-01-01T12:00:00Z')
for kv in sys.argv[4:]: k,v=kv.split('=',1); a[k]=json.loads(v) if v[0]=='[' else v
json.dump(a,open(out,'w'))
PY
}
pub() { python3 "$here/publier.py" "$W/politique.json" "$W/a.json" "$1"; }
L=$W/fx-lodash/correctif M=$W/fx-marked/correctif B=appguardian/lodash-4-18-1
ap "$W/a.json" $B "$L"
echo "1 coupure juste après l'envoi :   $(M0_COUPURE=1 pub "$L")"; sleep 3; echo "  $(mrs $B)"
echo "2 reprise :                       $(pub "$L")"
echo "3 cinq reprises simultanées :     $(for i in 1 2 3 4 5; do pub "$L" & done | cut -d' ' -f1 | sort | uniq -c | tr '\n' ' ')"; sleep 2; echo "  $(mrs $B)"
ap "$W/a.json" appguardian/marked-4-3-0 "$M"
echo "4 première publication, cinq fois en même temps : $(for i in 1 2 3 4 5; do pub "$M" & done | cut -d' ' -f1 | sort | uniq -c | tr '\n' ' ')"; sleep 4; echo "  $(mrs appguardian/marked-4-3-0)"
echo "— serveur compromis : refus locaux"
for kv in projet=root/autre cible=production branche=main branche=appguardian/../main 'fichiers=["package.json",".gitlab-ci.yml"]' 'fichiers=["package.json","../x/package.json"]'; do ap "$W/a.json" appguardian/x "$L" "$kv"; echo "  $kv → $(pub "$L")"; done
ap "$W/a.json" appguardian/x "$L"; echo "  contenu remplacé après approbation → $(pub "$M")"
ap "$W/a.json" appguardian/x "$L" base=$(printf '1%.0s' {1..40}); echo "  révision changée → $(pub "$L")"
ap "$W/a.json" $B "$M"; echo "  branche existante, autre contenu → $(pub "$M")"
echo "— ce que GitLab refuse ou permet à ce jeton (témoins)"
C="$W/w"; rm -rf "$C"; export GIT_SSL_CAINFO="$GITLAB_CA" GIT_TERMINAL_PROMPT=0 GIT_CONFIG_GLOBAL=/dev/null; U="https://oauth2:$(cat "$W/publication.token")@$host/$P.git"; git clone -q "$U" "$C" 2>/dev/null; cd "$C"
git config user.name S; git config user.email s@example.invalid; echo '# x' >> .gitlab-ci.yml; git commit -qam x
git push -q "$U" HEAD:main 2>/dev/null && echo "  écrire sur main : PERMIS" || echo "  écrire sur main : refusé"
git push -q "$U" HEAD:refs/heads/libre 2>/dev/null && echo "  modifier la CI sur une autre branche : PERMIS, donc la politique locale est indispensable" || echo "  modifier la CI : refusé"; git push -q "$U" :refs/heads/libre 2>/dev/null
echo "  API avec le jeton de publication : $(T=publication get '' | cut -c1-80)"
