#!/usr/bin/env python3
"""Construit une archive OCI SYNTHETIC multi-plateforme, déterministe, sans daemon ni réseau.

L'image décrit une fausse Alpine 3.15 avec d'anciens paquets ; elle ne contient aucun
binaire et n'est jamais démarrée.
"""
import gzip, hashlib, io, json, pathlib, sys, tarfile

APK_DB = """C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=
P:{name}
V:{version}
A:{arch}
S:1
I:1
T:SYNTHETIC
U:https://example.invalid
L:MIT
o:{name}

"""
PACKAGES = [("busybox", "1.34.1-r3"), ("openssl", "1.1.1l-r7"), ("libcrypto1.1", "1.1.1l-r7"), ("zlib", "1.2.11-r3")]
ORIGIN = {"libcrypto1.1": "openssl"}


def tar_bytes(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def main(out):
    blobs = {}

    def put(data, media):
        digest = hashlib.sha256(data).hexdigest()
        blobs[digest] = data
        return {"mediaType": media, "digest": f"sha256:{digest}", "size": len(data)}

    manifests = []
    for arch, apk_arch in (("amd64", "x86_64"), ("arm64", "aarch64")):
        db = "".join(
            APK_DB.format(name=n, version=v, arch=apk_arch).replace(f"o:{n}", f"o:{ORIGIN.get(n, n)}") for n, v in PACKAGES
        )
        layer = tar_bytes([
            ("etc/os-release", b'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.15.0\n'),
            ("etc/alpine-release", b"3.15.0\n"),
            ("lib/apk/db/installed", db.encode()),
        ])
        config = json.dumps({
            "architecture": arch, "os": "linux",
            "config": {"Labels": {"org.opencontainers.image.title": "SYNTHETIC"}},
            "rootfs": {"type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(layer).hexdigest()]},
        }, sort_keys=True).encode()
        manifest = json.dumps({
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": put(config, "application/vnd.oci.image.config.v1+json"),
            "layers": [put(gzip.compress(layer, mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip")],
        }, sort_keys=True).encode()
        manifests.append(put(manifest, "application/vnd.oci.image.manifest.v1+json")
                         | {"platform": {"architecture": arch, "os": "linux"}})

    def write(path, entries):
        index = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                            "manifests": entries}, sort_keys=True).encode()
        files = [("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", index)]
        files += [(f"blobs/sha256/{d}", b) for d, b in sorted(blobs.items())]
        with open(f"{path}.tar", "wb") as fh:
            fh.write(tar_bytes(files))
        # Trivy 0.77 exige un OCI layout extrait ; Syft accepte l'archive.
        for name, data in files:
            target = pathlib.Path(path, name)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

    # Une archive et un layout par plateforme : sélection explicite.
    for entry in manifests:
        arch = entry["platform"]["architecture"]
        write(f"{out}/image-{arch}", [entry])
        print(arch, entry["digest"])


main(sys.argv[1])
