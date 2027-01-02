"""Spike M0, jetable : correctif minimal d'une dépendance, calculé dans la sandbox à partir des seuls manifeste et verrou.
usage : fix.py npm|composer <dépôt> <paquet> <version> <dossier de sortie>"""
import json, os, re, shutil, subprocess, sys, tempfile, hashlib, difflib
eco, repo, name, version, out = sys.argv[1:6]
here = os.path.dirname(os.path.abspath(__file__))
FILES = {'npm': ['package.json', 'package-lock.json'], 'composer': ['composer.json', 'composer.lock']}[eco]
IMAGE = {'npm': 'node:22-alpine', 'composer': 'composer:2'}[eco]
def stop(code, why): print(json.dumps({'statut': code, 'motif': why}, ensure_ascii=False)); sys.exit(1)
before = {f: open(os.path.join(repo, f)).read() for f in FILES}
manifest, lock = (json.loads(before[f]) for f in FILES)

# 1. Refus avant toute exécution : seules des dépendances de registre, nommées et versionnées.
if eco == 'npm':
    if manifest.get('workspaces'): stop('NON_PRIS_EN_CHARGE', 'espaces de travail npm')
    spec = re.compile(r'^(\^|~|>=)?\d+(\.(\d+|x)){0,2}(-[0-9A-Za-z.-]+)?$|^\*$')
    for k in ('dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'):
        for n, v in manifest.get(k, {}).items():
            if not spec.match(v): stop('SOURCE_REFUSEE', f'{n} : {v[:60]}')
    for p, e in lock['packages'].items():
        if p and not e.get('resolved', '').startswith('https://registry.npmjs.org/') : stop('SOURCE_REFUSEE', f'{p} : {str(e.get("resolved"))[:60]}')
else:
    if manifest.get('repositories'): stop('SOURCE_REFUSEE', 'dépôts Composer personnalisés')
    for p in lock['packages'] + lock['packages-dev']:
        if not p.get('notification-url', '').startswith('https://packagist.org/'): stop('SOURCE_REFUSEE', p['name'])
if os.path.exists(os.path.join(repo, '.npmrc')): print('note : .npmrc du dépôt ignoré')

work = tempfile.mkdtemp(dir=out); os.chmod(work, 0o777)
def put(f, text):
    p = os.path.join(work, f); open(p, 'w').write(text); os.chmod(p, 0o666)
for f, t in before.items(): put(f, t)
def run(*a): return subprocess.run([os.path.join(here, 'sandbox.sh'), IMAGE, work, *a], capture_output=True, text=True)

# 2. Changement minimal, dans le style de version du projet.
direct = None
for k in (('dependencies', 'devDependencies') if eco == 'npm' else ('require', 'require-dev')):
    if name in manifest.get(k, {}): direct = manifest[k][name]
if direct is not None:
    prefix = re.match(r'^(\^|~|>=)?', direct).group(0)
    line = re.compile(r'("%s"\s*:\s*")%s(")' % (re.escape(name), re.escape(direct)))
    text, n = line.subn(lambda m: m[1] + prefix + version + m[2], before[FILES[0]])
    if n != 1: stop('AMBIGU', f'{name} déclaré {n} fois')
    put(FILES[0], text)
if eco == 'npm':
    r = run('npm', 'install' if direct is not None else 'update', *([] if direct is not None else [name]), '--package-lock-only', '--ignore-scripts')
else:
    base = ['composer', '--no-interaction', '--no-plugins', '--no-scripts']
    conf = json.loads(open(os.path.join(work, FILES[0])).read())
    original = open(os.path.join(work, FILES[0])).read()
    conf.setdefault('config', {})['secure-http'] = False   # seul hôte joignable : le relais, lui-même en HTTPS vers le registre
    # La version de PHP du projet, pas celle de la sandbox, décide de ce qui est installable.
    php = conf['config'].setdefault('platform', {}).setdefault('php', '.'.join((re.findall(r'\d+', conf.get('require', {}).get('php', '')) + ['0', '0'])[:3]))
    if php.startswith('0'): stop('PHP_INCONNU', 'aucune version de PHP déclarée')
    conf['repositories'] = [{'type': 'composer', 'url': 'http://m0-relay:8080/composer'}, {'packagist.org': False}]
    put(FILES[0], json.dumps(conf))
    r = run(*base, 'update', name, '--with', f'{name}:{version}', '--with-dependencies', '--minimal-changes', '--no-install', '--no-audit', '--ignore-platform-req=ext-*')
    put(FILES[0], original)
if r.returncode: stop('ECHEC', (r.stderr or r.stdout).strip()[-500:])

# 3. Contrôle du résultat : rien n'est cru sur parole.
extra = sorted(set(os.listdir(work)) - set(FILES))
if extra: stop('FICHIERS_INATTENDUS', str(extra))
after = {f: open(os.path.join(work, f)).read() for f in FILES}
new = json.loads(after[FILES[1]])
if eco == 'composer':
    new.pop('platform-overrides', None) if 'platform' not in json.loads(after[FILES[0]]).get('config', {}) else None
    for p in new['packages'] + new['packages-dev']: p['notification-url'] = 'https://packagist.org/downloads/'
    # Empreinte recalculée par Composer lui-même sur le vrai manifeste.
    keys = ['name','version','require','require-dev','conflict','replace','provide','minimum-stability','prefer-stable','repositories','extra']
    m = json.loads(after[FILES[0]]); rel = {k: m[k] for k in keys if k in m}
    if 'platform' in m.get('config', {}): rel['config'] = {'platform': m['config']['platform']}
    new['content-hash'] = hashlib.md5(json.dumps(dict(sorted(rel.items())), separators=(',', ':')).replace('/', '\\/').encode()).hexdigest()
    after[FILES[1]] = json.dumps(new, indent=4, ensure_ascii=False).replace('    ', '    ') + '\n'
def table(l): return {p: (e['version'], e.get('hasInstallScript', False)) for p, e in l['packages'].items() if p} if eco == 'npm' else {p['name']: (p['version'].removeprefix('v'), p.get('type') == 'composer-plugin') for p in l['packages'] + l['packages-dev']}
a, b = table(lock), table(new)
if eco == 'npm':
    bad = [p for p, e in new['packages'].items() if p and not (e.get('resolved', '').startswith('https://registry.npmjs.org/') and e.get('integrity'))]
    if bad: stop('SOURCE_REFUSEE', str(bad[:3]))
num = lambda v: tuple(int(x) for x in re.findall(r'\d+', v)[:3])
left = {p: v for p, (v, _) in b.items() if p.split('node_modules/')[-1] == name and num(v) < num(version)}
if left:
    parents = {p.split('node_modules/')[-1] + '@' + e['version']: e['dependencies'][name] for p, e in lock['packages'].items() if p and name in e.get('dependencies', {})} if eco == 'npm' else {}
    stop('PARENT_BLOQUANT', f'{name} reste en {sorted(set(left.values()))} ; imposé par {parents}')
res = os.path.join(out, 'correctif'); shutil.rmtree(res, True); os.makedirs(res)
diff = ''
for f in FILES:
    open(os.path.join(res, f), 'w').write(after[f]); diff += ''.join(difflib.unified_diff(before[f].splitlines(True), after[f].splitlines(True), 'a/' + f, 'b/' + f))
open(os.path.join(res, 'correctif.diff'), 'w').write(diff); shutil.rmtree(work)
print(json.dumps({'statut': 'PROPOSE', 'direct': direct is not None, 'changés': {p.split('node_modules/')[-1]: f'{a[p][0]} → {b[p][0]}' for p in b if p in a and a[p][0] != b[p][0]},
  'ajoutés': sorted(p for p in b if p not in a), 'retirés': sorted(p for p in a if p not in b), "nouveaux scripts d'installation": sorted(p for p in b if b[p][1] and not a.get(p, (0, 0))[1]),
  'lignes du diff': diff.count('\n+') + diff.count('\n-'), 'empreinte du correctif': hashlib.sha256(diff.encode()).hexdigest()[:16]}, ensure_ascii=False, indent=1))
