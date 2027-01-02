"""Transforme les verrous SYNTHETIC du spike M0 en arborescence installée, telle qu'une image la contient. Usage : verrous sortie"""
import json, os, re, sys
src, out = sys.argv[1], sys.argv[2]
def write(path, text):
    path = os.path.join(out, path); os.makedirs(os.path.dirname(path), exist_ok=True); open(path, "w").write(text)
for key, p in json.load(open(f"{src}/npm/package-lock.json"))["packages"].items():
    if key: write(f"app/{key}/package.json", json.dumps({"name": key.removeprefix("node_modules/"), "version": p["version"]}))
packages = json.load(open(f"{src}/composer/composer.lock"))["packages"]
write("app/vendor/composer/installed.json", json.dumps({"packages": [p | {"install-path": "../" + p["name"]} for p in packages], "dev": False, "dev-package-names": []}))
for name, version in re.findall(r'name = "(.+)"\nversion = "(.+)"', open(f"{src}/pypi/poetry.lock").read()):
    write(f"usr/lib/python3/dist-packages/{re.sub('[-.]+', '_', name)}-{version}.dist-info/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
for name, version in re.findall(r"^    (\S+) \((.+)\)$", open(f"{src}/gem/Gemfile.lock").read(), re.M):
    write(f"usr/lib/ruby/gems/3.4.0/specifications/{name}-{version}.gemspec", f'Gem::Specification.new do |s|\n  s.name = "{name}".freeze\n  s.version = "{version}"\n  s.licenses = ["MIT".freeze]\nend\n')
libraries = {f"{n}/{p['resolved']}": {"type": "package", "serviceable": True, "sha512": ""} for n, p in json.load(open(f"{src}/nuget/packages.lock.json"))["dependencies"]["net8.0"].items()}
write("app/synthetic.deps.json", json.dumps({"runtimeTarget": {"name": ".NETCoreApp,Version=v8.0"}, "targets": {".NETCoreApp,Version=v8.0": {k: {"runtime": {"lib/net8.0/x.dll": {}}} for k in libraries}}, "libraries": libraries}))
