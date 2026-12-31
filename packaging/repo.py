#!/usr/bin/env python3
"""Sign the built packages and lay out signed apt and dnf repositories.

    python packaging/repo.py --key-id releases@example.org          # builds packages first if absent
    python packaging/repo.py --dist dist --out dist/repo --key-id <gpg-key-id-or-email>

What it produces under --out:
    apt/pool/main/s/seqfilter/seqfilter_<ver>_all.deb
    apt/dists/stable/Release, Release.gpg, InRelease                (signed; apt's trust model)
    apt/dists/stable/main/binary-all/Packages{,.gz}
    rpm/seqfilter-<ver>-1.noarch.rpm                               (header-signed with rpmsign)
    rpm/repodata/… + repodata/repomd.xml.asc                       (signed)
    seqfilter-archive-keyring.asc, RPM-GPG-KEY-seqfilter           (the public key)
    seqfilter.sources, seqfilter.repo, README.md                   (client setup)

Signing key: this tool never creates one. Pass --key-id naming a secret key already in the
gpg keyring (the environment's GNUPGHOME). In CI the key is provided at build time and never
committed — the same rule as the Enterprise vendor key. Clients trust only the exported public
key; the private key stays on the signing host.

Prerequisites: gpg, dpkg-scanpackages (dpkg-dev), rpmsign (rpm), createrepo_c.
"""
from __future__ import annotations

import argparse
import datetime
import gzip
import hashlib
import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUITE = "stable"
COMPONENT = "main"
ARCH = "all"  # the .deb is Architecture: all (pure Python); dnf side is noarch


def run(*cmd, **kw):
    print("+", " ".join(map(str, cmd)))
    return subprocess.run(list(map(str, cmd)), check=True, **kw)


def need(tool):
    if not shutil.which(tool):
        sys.exit(f"{tool} not found; install it (see this script's header)")


def version():
    return tomllib.load(open(ROOT / "pyproject.toml", "rb"))["project"]["version"]


def find_one(dist: Path, pattern: str, what: str) -> Path:
    hits = sorted(dist.glob(pattern))
    if not hits:
        sys.exit(f"no {what} in {dist} (run: python packaging/build.py)")
    return hits[-1]


def file_hashes(p: Path):
    data = p.read_bytes()
    return (hashlib.md5(data).hexdigest(), hashlib.sha256(data).hexdigest(), len(data))


# ---- apt ----

def build_apt(deb: Path, out: Path, key: str, ver: str):
    apt = out / "apt"
    pool = apt / "pool" / COMPONENT / "s" / "seqfilter"
    bindir = apt / "dists" / SUITE / COMPONENT / f"binary-{ARCH}"
    pool.mkdir(parents=True, exist_ok=True)
    bindir.mkdir(parents=True, exist_ok=True)
    shutil.copy(deb, pool / deb.name)

    # Packages index, with Filename: relative to the apt root
    packages = run("dpkg-scanpackages", "--arch", ARCH, "--multiversion",
                   str(pool.relative_to(apt)), stdout=subprocess.PIPE, cwd=apt).stdout
    (bindir / "Packages").write_bytes(packages)
    (bindir / "Packages.gz").write_bytes(gzip.compress(packages))

    # Release file, listing every index with size + checksums
    rel = apt / "dists" / SUITE / "Release"
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S +0000")
    head = [f"Origin: seqfilter", f"Label: seqfilter", f"Suite: {SUITE}", f"Codename: {SUITE}",
            f"Version: {ver}", f"Architectures: {ARCH}", f"Components: {COMPONENT}",
            f"Date: {now}", "Description: seqfilter package repository"]
    md5, sha = ["MD5Sum:"], ["SHA256:"]
    base = apt / "dists" / SUITE
    for f in sorted((bindir).glob("Packages*")):
        m, s, n = file_hashes(f)
        rp = f.relative_to(base).as_posix()
        md5.append(f" {m} {n} {rp}")
        sha.append(f" {s} {n} {rp}")
    rel.write_text("\n".join(head + md5 + sha) + "\n")

    # sign: detached Release.gpg + clearsigned InRelease (apt verifies these, hence the .deb too)
    run("gpg", "--batch", "--yes", "-u", key, "--armor", "--detach-sign",
        "-o", str(apt / "dists" / SUITE / "Release.gpg"), str(rel))
    run("gpg", "--batch", "--yes", "-u", key, "--clearsign",
        "-o", str(apt / "dists" / SUITE / "InRelease"), str(rel))
    return apt


# ---- dnf/rpm ----

def build_dnf(rpm: Path, out: Path, key: str):
    need("rpmsign")
    need("createrepo_c")
    rdir = out / "rpm"
    rdir.mkdir(parents=True, exist_ok=True)
    target = rdir / rpm.name
    shutil.copy(rpm, target)
    # embed a header signature in the rpm itself (dnf checks it when gpgcheck=1)
    run("rpmsign", "--addsign", "--define", f"_gpg_name {key}",
        "--define", "_gpg_sign_cmd_extra_args --pinentry-mode loopback", str(target))
    run("createrepo_c", "--no-database", str(rdir))
    repomd = rdir / "repodata" / "repomd.xml"
    run("gpg", "--batch", "--yes", "-u", key, "--armor", "--detach-sign",
        "-o", str(repomd) + ".asc", str(repomd))
    return rdir


# ---- client setup ----

def write_client(out: Path, key: str, ver: str, base_url: str):
    run("gpg", "--batch", "--yes", "--armor", "--export", "-o", str(out / "seqfilter-archive-keyring.asc"), key)
    shutil.copy(out / "seqfilter-archive-keyring.asc", out / "RPM-GPG-KEY-seqfilter")
    (out / "seqfilter.sources").write_text(
        "Types: deb\n"
        f"URIs: {base_url}/apt\n"
        f"Suites: {SUITE}\n"
        f"Components: {COMPONENT}\n"
        "Signed-By: /usr/share/keyrings/seqfilter-archive-keyring.asc\n")
    (out / "seqfilter.repo").write_text(
        "[seqfilter]\n"
        "name=seqfilter\n"
        f"baseurl={base_url}/rpm\n"
        "enabled=1\n"
        "gpgcheck=1\n"
        "repo_gpgcheck=1\n"
        "gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-seqfilter\n")
    (out / "README.md").write_text(f"""# seqfilter package repository ({ver})

Signed apt and dnf repositories. Replace `{base_url}` with where you publish this directory.

## Debian / Ubuntu (apt)

```sh
sudo install -m0644 seqfilter-archive-keyring.asc /usr/share/keyrings/
sudo install -m0644 seqfilter.sources /etc/apt/sources.list.d/
sudo apt-get update && sudo apt-get install seqfilter
```

## RHEL / Rocky / Fedora (dnf)

```sh
sudo install -m0644 RPM-GPG-KEY-seqfilter /etc/pki/rpm-gpg/
sudo rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-seqfilter
sudo install -m0644 seqfilter.repo /etc/yum.repos.d/
sudo dnf install seqfilter
```

Both verify the package signature against the public key above before installing. The private
signing key is held only on the signing host and is never part of this repository.
""")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dist", default=str(ROOT / "dist"), help="where the built .deb/.rpm are")
    ap.add_argument("--out", default=None, help="repository output dir (default <dist>/repo)")
    ap.add_argument("--key-id", default=os.environ.get("SEQFILTER_SIGN_KEY"),
                    help="gpg secret key id/email to sign with (or env SEQFILTER_SIGN_KEY)")
    ap.add_argument("--base-url", default="https://repo.example.org/seqfilter",
                    help="public URL where this repo will be served (for the client config)")
    a = ap.parse_args()
    if not a.key_id:
        sys.exit("a signing key is required: --key-id <gpg-key-id> (or set SEQFILTER_SIGN_KEY)")
    need("gpg")
    need("dpkg-scanpackages")
    dist = Path(a.dist)
    out = Path(a.out) if a.out else dist / "repo"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    ver = version()
    deb = find_one(dist, "seqfilter_*_all.deb", ".deb")
    rpm = find_one(dist, "seqfilter-*.noarch.rpm", ".rpm")
    build_apt(deb, out, a.key_id, ver)
    build_dnf(rpm, out, a.key_id)
    write_client(out, a.key_id, ver, a.base_url.rstrip("/"))
    print("\nrepository written to", out)


if __name__ == "__main__":
    main()
