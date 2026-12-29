# Verifying a seqfilter release

Every seqfilter release is built in GitHub Actions, not on anyone's laptop, and
ships artifacts you can check **independently and for free** — without taking our
word for anything. This page shows how.

All commands below use the public releases at
`https://github.com/zoranpetrovvrsac-svg/seqfilter/releases`. Replace
`<version>` with the release you downloaded (for example `0.23.1`).

## 1. Integrity — is this the genuine, unmodified package?

**a. Checksums.** Every release includes a `SHA256SUMS` file. Download it next to
the package and run:

```bash
sha256sum -c SHA256SUMS
```

Every listed file must report `OK`.

**b. Build provenance.** Every release artifact carries a signed build-provenance
attestation (Sigstore). With the free GitHub CLI:

```bash
gh attestation verify seqfilter-<version>-py3-none-any.whl \
  --repo zoranpetrovvrsac-svg/seqfilter
```

This checks, against Sigstore's public transparency log — **not** against anything
we host — that the exact bytes you hold were built by this repository's release
workflow, from a named commit. It works on the wheel, the source tarball, the
`.deb`, the `.rpm`, and the appliance image. A tampered or laptop-built package
fails.

## 2. What's inside — components and known vulnerabilities

Every release ships a CycloneDX software bill of materials
(`seqfilter-<version>.cdx.json`). Scan it against public vulnerability databases
with any free scanner you trust — your choice, not our tool:

```bash
osv-scanner --sbom=seqfilter-<version>.cdx.json
# or: trivy sbom seqfilter-<version>.cdx.json
# or: grype sbom:seqfilter-<version>.cdx.json
```

## 3. The source — read it and rebuild it

seqfilter is open source (Apache-2.0). You do not have to trust the published
package at all: clone the tag, read the code, run the tests, and rebuild.

```bash
git clone https://github.com/zoranpetrovvrsac-svg/seqfilter
cd seqfilter && git checkout v<version>
python -m pytest            # run the test suite yourself
python -m build             # rebuild the wheel and source tarball
```

## 4. Bug-finding you can run yourself

- **Fuzzing.** The generated C fast path has a coverage-guided libFuzzer target
  and an ASan/UBSan build under `fuzz/`, plus a Python reference differential
  oracle in `tools/fuzz_gate.py`. Run them to hunt memory-safety bugs; any crash
  or sanitizer hit is reproducible.
- **Static analysis.** CodeQL runs on this repository (security-and-quality
  queries); results appear in the **Security** tab. You are free to run your own
  tools (for example `semgrep` or `bandit`) against the source as well.
- **Tests and CI.** The full CI workflow (`.github/workflows/ci.yml`) is public;
  you can reproduce every job.

## 5. Found a problem?

Please report it **privately** — see [SECURITY.md](../SECURITY.md) for the
disclosure channel and our good-faith safe-harbour policy.

---

### A note on seqfilter Enterprise

seqfilter Enterprise is distributed separately. Its packages also carry a signed
build-provenance attestation, a `SHA256SUMS`/`.sha256` checksum, and a CycloneDX
SBOM, so steps 1 and 2 above apply to it too — verify provenance with
`--repo zoranpetrovvrsac-svg/seqfilter-enterprise`. Because Enterprise is not open
source, the read-the-source and rebuild checks (step 3) and source static analysis
apply to this open gateway only.
