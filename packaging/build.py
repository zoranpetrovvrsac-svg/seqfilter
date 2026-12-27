#!/usr/bin/env python3
"""Build Linux install packages: seqfilter_<version>_all.deb and seqfilter-<version>-1.noarch.rpm.

    python packaging/build.py                 # both, from a fresh wheel, into dist/
    python packaging/build.py --deb --wheel dist/seqfilter-0.12.0-py3-none-any.whl

What a package installs:
    /usr/bin/seqfilter, seqfilter-gate, seqfilter-console   commands (system Python 3.10+)
    /usr/lib/seqfilter/                                     the Python package (+ tomli for 3.10)
    /etc/seqfilter/gate.toml                                configuration (kept on upgrades)
    /usr/lib/systemd/system/seqfilter-gate.service          gateway service, restarts by itself
    /usr/lib/systemd/system/seqfilter-console.service       web console service
    /usr/lib/systemd/system/seqfilter-archive-copy.timer    copies the other gateway's archive (off)
    /usr/share/polkit-1/rules.d/50-seqfilter.rules          console may restart the gateway, nothing else
    /usr/share/seqfilter/                                   health check and example for keepalived
    /usr/share/doc/seqfilter/                               README and guides
and creates the `seqfilter` system user and /var/lib/seqfilter. Services are not started
until an administrator has set the configuration and enabled them.

The gateway program is compiled on the server from the rules, so the packages depend on a C
compiler and the OpenSSL and zlib development files (the build is cached; only a rule change
compiles again).
"""
from __future__ import annotations

import argparse
import glob
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = ROOT / "packaging" / "files"
COMMANDS = {"seqfilter": "seqfilter.cli", "seqfilter-gate": "seqfilter.gate",
            "seqfilter-console": "seqfilter.console.server"}
DOCS = ["README.md", "CHANGELOG.md", "SECURITY.md", "LICENSE", "NOTICE", "docs/gate.md", "docs/console.md",
        "docs/troubleshooting.md", "docs/security.md", "docs/install.md", "docs/migration.md",
        "docs/high-availability.md", "docs/cloud.md"]
SUMMARY = "Security log gateway in front of the SIEM, with web console"
DESCRIPTION = ("seqfilter-gate receives syslog from firewalls and servers, sends the security-relevant\n"
               "events to the SIEM and keeps everything in a compressed archive. Includes the web\n"
               "console (rules with four-eyes approval, audit log, health check, self-repair).")
DEB_DEPENDS = "python3 (>= 3.10), gcc, libc6-dev, libssl-dev, zlib1g-dev, adduser | passwd, polkitd | policykit-1"
RPM_REQUIRES = ["(python3 >= 3.10 or python3.11 or python3.12 or python3.13)", "gcc", "glibc-devel",
                "openssl-devel", "zlib-devel", "shadow-utils", "polkit"]


def run(*cmd, **kw):
    print("+", " ".join(map(str, cmd)))
    subprocess.run(list(map(str, cmd)), check=True, **kw)


def version():
    return tomllib.load(open(ROOT / "pyproject.toml", "rb"))["project"]["version"]


def wheel(path=None):
    if path:
        return Path(path)
    out = Path(tempfile.mkdtemp())
    run(sys.executable, "-m", "pip", "wheel", "--no-deps", "-q", "-w", out, ROOT)
    return next(out.glob("seqfilter-*.whl"))


def stage(whl: Path, root: Path):
    """The installed file tree, shared by both package formats."""
    lib = root / "usr/lib/seqfilter"
    run(sys.executable, "-m", "pip", "install", "-q", "--no-deps", "--no-compile", "--target", lib, whl)
    # tomli: needed only on Python 3.10; vendored so no extra package is required
    run(sys.executable, "-m", "pip", "install", "-q", "--no-deps", "--no-compile", "--target", lib,
        "--only-binary=:all:", "--platform", "any", "--implementation", "py", "--python-version", "3.10",
        "tomli==2.2.1")                                       # the pure-Python build, for every CPU
    if any(lib.rglob("*.so")):
        sys.exit("a compiled file ended up in the package; it must stay architecture-independent")
    for p in list(lib.glob("*.dist-info")):
        if p.name.startswith("tomli"):
            (root / "usr/share/doc/seqfilter").mkdir(parents=True, exist_ok=True)
            lic = next(p.glob("**/LICENSE*"), None)
            if lic:
                shutil.copy(lic, root / "usr/share/doc/seqfilter/LICENSE.tomli")
    shutil.rmtree(lib / "bin", ignore_errors=True)             # pip's own entry scripts: replaced below
    for d in lib.rglob("__pycache__"):
        shutil.rmtree(d)
    bindir = root / "usr/bin"
    bindir.mkdir(parents=True)
    tmpl = (FILES / "wrapper.sh").read_text()
    for name, module in COMMANDS.items():
        f = bindir / name
        f.write_text(tmpl.replace("@NAME@", name).replace("@MODULE@", module))
        f.chmod(0o755)
    (root / "etc/seqfilter").mkdir(parents=True)
    shutil.copy(FILES / "gate.toml", root / "etc/seqfilter/gate.toml")
    unitdir = root / "usr/lib/systemd/system"
    unitdir.mkdir(parents=True)
    for u in ("seqfilter-gate.service", "seqfilter-console.service", "seqfilter-archive-copy.service",
              "seqfilter-archive-copy.timer"):
        shutil.copy(FILES / u, unitdir / u)
    pk = root / "usr/share/polkit-1/rules.d"
    pk.mkdir(parents=True)
    shutil.copy(FILES / "50-seqfilter.rules", pk)
    doc = root / "usr/share/doc/seqfilter"
    doc.mkdir(parents=True, exist_ok=True)
    for d in DOCS:
        if (ROOT / d).exists():
            shutil.copy(ROOT / d, doc / Path(d).name)
    ha = root / "usr/share/seqfilter"                          # two gateways behind one address
    ha.mkdir(parents=True)
    shutil.copy(ROOT / "packaging/ha/seqfilter-ha-check", ha)
    (ha / "seqfilter-ha-check").chmod(0o755)
    shutil.copy(ROOT / "packaging/ha/keepalived.conf", ha / "keepalived.conf.example")
    shutil.copytree(ROOT / "integrations/cloud", ha / "cloud")
    sbin = root / "usr/lib/seqfilter-package"
    sbin.mkdir(parents=True)
    shutil.copy(FILES / "setup.sh", sbin / "setup.sh")
    (sbin / "setup.sh").chmod(0o755)
    for p in root.rglob("*"):
        if p.is_file() and not os.access(p, os.X_OK):
            p.chmod(0o644)
        elif p.is_dir():
            p.chmod(0o755)


def build_deb(whl, out, ver):
    with tempfile.TemporaryDirectory() as t:
        root = Path(t) / "pkg"
        stage(whl, root)
        deb = root / "DEBIAN"
        deb.mkdir()
        size = sum(p.stat().st_size for p in root.rglob("*") if p.is_file()) // 1024
        (deb / "control").write_text(
            f"Package: seqfilter\nVersion: {ver}\nArchitecture: all\nMaintainer: seqfilter <noreply@github.com>\n"
            f"Depends: {DEB_DEPENDS}\nRecommends: openssh-client\nSection: net\nPriority: optional\nInstalled-Size: {size}\n"
            f"Homepage: https://github.com/zoranpetrovvrsac-svg/seqfilter\n"
            f"Description: {SUMMARY}\n" + "".join(f" {l}\n" for l in DESCRIPTION.splitlines()))
        (deb / "conffiles").write_text("/etc/seqfilter/gate.toml\n")
        (deb / "postinst").write_text('#!/bin/sh\nset -e\nif [ "$1" = configure ]; then /usr/lib/seqfilter-package/setup.sh; fi\n')
        (deb / "prerm").write_text('#!/bin/sh\nset -e\nif [ "$1" = remove ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n'
                                   '    systemctl disable --now seqfilter-archive-copy.timer seqfilter-console seqfilter-gate >/dev/null 2>&1 || true\nfi\n')
        (deb / "postrm").write_text('#!/bin/sh\nset -e\nif command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi\n'
                                    'if [ "$1" = purge ]; then echo "seqfilter: /var/lib/seqfilter (archive, console database) was kept; remove it yourself if it is no longer needed."; fi\n')
        for s in ("postinst", "prerm", "postrm"):
            (deb / s).chmod(0o755)
        target = Path(out) / f"seqfilter_{ver}_all.deb"
        run("dpkg-deb", "--root-owner-group", "-Zxz", "--build", root, target)
        return target


def build_rpm(whl, out, ver):
    with tempfile.TemporaryDirectory() as t:
        t = Path(t)
        root = t / "stage"
        stage(whl, root)
        files = []
        for p in sorted(root.rglob("*")):
            rel = "/" + str(p.relative_to(root))
            if p.is_dir():
                if rel.startswith(("/usr/lib/seqfilter", "/usr/share/doc/seqfilter", "/etc/seqfilter",
                                   "/usr/lib/seqfilter-package")):
                    files.append(f"%dir {rel}")
            elif rel == "/etc/seqfilter/gate.toml":
                files.append(f"%config(noreplace) {rel}")
            else:
                files.append(rel)
        spec = t / "seqfilter.spec"
        spec.write_text(f"""Name: seqfilter
Version: {ver}
Release: 1
Summary: {SUMMARY}
License: Apache-2.0
URL: https://github.com/zoranpetrovvrsac-svg/seqfilter
BuildArch: noarch
{chr(10).join("Requires: " + r for r in RPM_REQUIRES)}
AutoReqProv: no

%description
{DESCRIPTION}

%install
cp -a {root}/. %{{buildroot}}/

%post
/usr/lib/seqfilter-package/setup.sh

%preun
if [ "$1" = 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now seqfilter-archive-copy.timer seqfilter-console seqfilter-gate >/dev/null 2>&1 || true
fi

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload || true; fi

%files
{chr(10).join(files)}
""")
        run("rpmbuild", "-bb", "--define", f"_topdir {t / 'rpm'}", "--define", "_build_id_links none",
            "--define", "__os_install_post %{nil}", spec)
        built = next((t / "rpm/RPMS/noarch").glob("*.rpm"))
        target = Path(out) / built.name
        shutil.copy(built, target)
        return target


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--deb", action="store_true")
    ap.add_argument("--rpm", action="store_true")
    ap.add_argument("--wheel")
    ap.add_argument("--out", default=str(ROOT / "dist"))
    a = ap.parse_args()
    both = not (a.deb or a.rpm)
    os.makedirs(a.out, exist_ok=True)
    ver, whl = version(), wheel(a.wheel)
    made = []
    if a.deb or both:
        made.append(build_deb(whl, a.out, ver))
    if a.rpm or both:
        if not shutil.which("rpmbuild"):
            sys.exit("rpmbuild not found (apt install rpm, or dnf install rpm-build)")
        made.append(build_rpm(whl, a.out, ver))
    for m in made:
        print("built", m)


if __name__ == "__main__":
    main()
