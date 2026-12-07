#!/usr/bin/env python3
"""Write a CycloneDX 1.5 software bill of materials (SBOM) for a seqfilter release.

    python tools/sbom.py dist/ > dist/seqfilter-<version>.cdx.json

Lists the package with the SHA-256 of each release file, its one Python dependency (tomli,
only on Python < 3.11), and the C libraries the standalone gateway links (OpenSSL, zlib),
which come from the build machine's operating system.
"""
import hashlib
import json
import sys
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

root = Path(__file__).resolve().parent.parent
proj = tomllib.load(open(root / "pyproject.toml", "rb"))["project"]
name, version = proj["name"], proj["version"]
dist = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "dist"
files = sorted(p for p in dist.glob(f"{name}-{version}*") if p.suffix in (".whl", ".gz"))

doc = {
    "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
    "serialNumber": f"urn:uuid:{uuid.uuid4()}",
    "metadata": {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "component": {
            "type": "application", "bom-ref": f"pkg:pypi/{name}@{version}", "name": name, "version": version,
            "purl": f"pkg:pypi/{name}@{version}",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
            "externalReferences": [{"type": "vcs", "url": "https://github.com/zoranpetrovvrsac-svg/seqfilter"}],
        },
        "properties": [{"name": f"file:{p.name}:sha256", "value": hashlib.sha256(p.read_bytes()).hexdigest()}
                       for p in files],
    },
    "components": [
        {"type": "library", "bom-ref": "pkg:pypi/tomli", "name": "tomli", "version": ">=1.1",
         "purl": "pkg:pypi/tomli", "scope": "optional",
         "description": "Python dependency only on Python < 3.11 (TOML reader; built into Python 3.11+)"},
        {"type": "library", "bom-ref": "openssl", "name": "openssl", "scope": "required",
         "description": "Linked into the standalone gateway from the build machine's OpenSSL (libssl, libcrypto)"},
        {"type": "library", "bom-ref": "zlib", "name": "zlib", "scope": "required",
         "description": "Linked into the standalone gateway from the build machine's zlib (archive compression)"},
    ],
    "dependencies": [{"ref": f"pkg:pypi/{name}@{version}", "dependsOn": ["pkg:pypi/tomli", "openssl", "zlib"]}],
}
json.dump(doc, sys.stdout, indent=2)
print()
