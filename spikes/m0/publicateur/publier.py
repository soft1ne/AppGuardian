"""Spike M0, jetable : publicateur. Il ne calcule rien, ne vérifie pas le correctif et n'exécute aucun contenu : il publie ce qui a été approuvé.
usage : publier.py <politique.json> <approbation.json> <dossier du correctif>"""
import hashlib, json, os, re, subprocess, sys, tempfile
policy, approval = (json.load(open(p)) for p in sys.argv[1:3]); patch = sys.argv[3]
def stop(code, why): print(f'{code} : {why}'); sys.exit(1)
# Politique LOCALE : le serveur ne peut pas l'élargir.
if approval['projet'] not in policy['projets']: stop('CIBLE_REFUSEE', approval['projet'])
branch = approval['branche']
if not re.fullmatch(r'appguardian/[a-z0-9-]{1,60}', branch): stop('BRANCHE_REFUSEE', branch)
if approval['cible'] != policy['projets'][approval['projet']]['cible']: stop('CIBLE_REFUSEE', approval['cible'])
files = {}
for f in approval['fichiers']:
    if not re.fullmatch(r'([A-Za-z0-9_-][A-Za-z0-9._-]*/){0,8}(package\.json|package-lock\.json|composer\.json|composer\.lock)', f): stop('FICHIER_REFUSE', f)
    files[f] = open(os.path.join(patch, f), 'rb').read()
digest = hashlib.sha256(b''.join(f.encode() + b'\0' + hashlib.sha256(c).digest() for f, c in sorted(files.items()))).hexdigest()
if digest != approval['empreinte']: stop('CONTENU_DIFFERENT', 'le correctif n\'est pas celui qui a été approuvé')
url = f"https://{policy['hote']}/{approval['projet']}.git"
with tempfile.TemporaryDirectory() as home:
    env = {'PATH': '/usr/bin:/bin', 'HOME': home, 'GIT_CONFIG_NOSYSTEM': '1', 'GIT_TERMINAL_PROMPT': '0', 'GIT_SSL_CAINFO': policy['ca'],
           'GIT_ASKPASS': os.path.join(home, 'ask'), 'GIT_DIR': os.path.join(home, 'r'),
           # Identité et date fixées par l'approbation : deux essais produisent exactement le même commit.
           **{f'GIT_{w}_{k}': v for w in ('AUTHOR', 'COMMITTER') for k, v in (('NAME', 'AppGuardian'), ('EMAIL', 'appguardian@example.invalid'), ('DATE', approval['date']))}}
    open(env['GIT_ASKPASS'], 'w').write(f"#!/bin/sh\ncase $1 in Username*) echo oauth2;; *) cat {policy['jeton']};; esac\n"); os.chmod(env['GIT_ASKPASS'], 0o700)
    def git(*a, data=None, ok=True):
        r = subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', *a], env=env, input=data, capture_output=True)
        if ok and r.returncode: stop('GIT', r.stderr.decode()[-300:])
        return r
    git('init', '-q', '--bare', env['GIT_DIR'])
    def remote(ref): return git('ls-remote', url, ref).stdout.decode().split('\t')[0]
    if remote('refs/heads/' + approval['cible']) != approval['base']: stop('REVISION_CHANGED', 'la base a changé depuis l\'approbation')
    git('fetch', '-q', '--depth=1', url, approval['base'])
    env['GIT_INDEX_FILE'] = os.path.join(home, 'index'); git('read-tree', approval['base'])
    for f, c in files.items():
        if not git('ls-files', f).stdout: stop('FICHIER_REFUSE', f + ' absent de la base')
        blob = git('hash-object', '-w', '--stdin', data=c).stdout.decode().strip(); git('update-index', '--cacheinfo', f'100644,{blob},{f}')
    tree = git('write-tree').stdout.decode().strip()
    commit = git('commit-tree', tree, '-p', approval['base'], data=f"{approval['titre']}\n\nAppGuardian-Approbation: {approval['empreinte'][:16]}\n".encode()).stdout.decode().strip()
    there = remote('refs/heads/' + branch)
    if there == commit: print(f'DEJA_PUBLIE {commit}'); sys.exit(0)
    if there: stop('BRANCHE_MODIFIEE', 'la branche existe avec un autre contenu : aucune écriture')
    r = git('push', f'--force-with-lease=refs/heads/{branch}:', '-o', 'merge_request.create', '-o', 'merge_request.draft', '-o', f"merge_request.target={approval['cible']}",
            '-o', f"merge_request.title={approval['titre']}", url, f'{commit}:refs/heads/{branch}', ok=False)
    if os.environ.get('M0_COUPURE'): print('COUPURE simulée après envoi'); os._exit(9)
    if r.returncode: stop('PUSH_REFUSE', r.stderr.decode()[-300:])
    print(f'PUBLIE {commit}')
