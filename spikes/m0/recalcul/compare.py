"""Compare deux rapports Trivy, constat par constat. usage : compare.py référence.json recalcul.json [inventaire.ndjson]"""
import json, sys, collections
def load(p):
    out = collections.defaultdict(list)
    for r in json.load(open(p)).get('Results') or []:
        for v in r.get('Vulnerabilities') or []:
            out[(r['Type'], v['VulnerabilityID'], v['PkgName'], v['InstalledVersion'])].append((v.get('Severity'), v.get('FixedVersion', ''), v.get('Status'), r['Target']))
    return out
a, b = load(sys.argv[1]), load(sys.argv[2])
fam = {'poetry':'python','python-pkg':'python','pip':'python','bundler':'gem','gemspec':'gem','gomod':'go','gobinary':'go','node-pkg':'npm','composer-vendor':'composer'}
norm = lambda d: {(fam.get(k[0],k[0]), k[1], k[2].lower().replace('_','-'), k[3].removeprefix('v')): v for k, v in d.items()}
a, b = norm(a), norm(b)
print(f"{'type':<12}{'référence':>10}{'retrouvés':>10}{'manquants':>10}{'en trop':>9}{'sévérité ≠':>12}{'correctif ≠':>12}")
for t in sorted({k[0] for k in a} | {k[0] for k in b}):
    x, y = {k for k in a if k[0]==t}, {k for k in b if k[0]==t}
    c = x & y
    print(f"{t:<12}{len(x):>10}{len(c):>10}{len(x-y):>10}{len(y-x):>9}{sum(a[k][0][0]!=b[k][0][0] for k in c):>12}{sum(a[k][0][1]!=b[k][0][1] for k in c):>12}")
    for k in sorted(x-y)[:3]: print('   manque', k)
    for k in sorted(y-x)[:3]: print('   en trop', k)
if len(sys.argv) > 3:
    where = collections.defaultdict(set)
    for l in open(sys.argv[3]):
        d = json.loads(l)
        if d['kind'] == 'component' : where[(d['name'].lower().replace('_','-'), d['version'].removeprefix('v'))] |= set(d['locations'])
    ok = sum({e[3] for e in a[k]} == where[(k[2], k[3])] for k in a if k in b)
    print(f"emplacement rétabli depuis l'inventaire : {ok} sur {len(set(a)&set(b))}")
