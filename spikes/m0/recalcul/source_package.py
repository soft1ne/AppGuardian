"""Essai : rend à une SBOM Syft le paquet source (« upstream ») que Trivy attend dans ses propres propriétés."""
import json, re, sys, urllib.parse as u
d = json.load(open(sys.argv[1])); n = 0
for c in d['components']:
    p = c.get('purl', '')
    if not p.startswith(('pkg:deb/', 'pkg:apk/', 'pkg:rpm/')): continue
    kind = p[4:7]; q = dict(u.parse_qsl(p.partition('?')[2]))
    full = c['version']; name, _, src = q.get('upstream', c['name']).partition('@'); src = src or full
    epoch, sep, rest = src.partition(':')
    if not sep: epoch, rest = '', src
    v, _, rel = rest.rpartition('-') if kind != 'apk' and '-' in rest else (rest, '', '')
    props = {'SrcName': name, 'SrcVersion': v, 'PkgType': {'deb': 'debian', 'apk': 'alpine'}.get(kind, kind)}
    if rel: props['SrcRelease'] = rel
    if epoch: props['SrcEpoch'] = epoch
    c['properties'] = [{'name': 'aquasecurity:trivy:' + k, 'value': x} for k, x in props.items()]; n += 1
json.dump(d, open(sys.argv[2], 'w')); print(n, 'paquets système convertis')
