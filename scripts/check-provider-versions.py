#!/usr/bin/env python3
"""The crypto providers resolve to the versions whose source the key-erasure evidence cites.

RFC7714-13.1-3 (docs/conformance/audit/rfc7714.md) is closed partly on the providers' source:
that each overwrites its key-holding memory before releasing it, at a given version (owner
ruling 2026-11-29; docs/conformance/audit/RULES.md, "Key erasure inside a dependency";
docs/key-erasure.md, "Inside the providers"). This script resolves rtci-crypto's dependency
graph with every provider feature (`cargo tree`, which builds nothing) and fails when a cited
crate resolves to another version, or when docs/key-erasure.md no longer names the version it
cites. On a failure: read the release points of the new version, update the table in
docs/key-erasure.md and CITED below together (docs/releasing.md, "Before").

Usage: ``python3 scripts/check-provider-versions.py`` (needs cargo and the crates.io index).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The crates whose source the evidence cites, at the versions it cites. A crate rtci-crypto takes
# at one version on some architectures and another elsewhere (RustCrypto's AES: 0.9 on AArch64,
# 0.8 on the rest, rtci-crypto/Cargo.toml) is cited at each: the graph of every target together
# must resolve to exactly those.
CITED = {
    "rtci-ring": "0.17.14",
    "aws-lc-sys": "0.48.0",
    "aws-lc-rs": "1.20.0",
    "aes": ("0.8.4", "0.9.4"),
    "ctr": ("0.9.2", "0.10.1"),
    "ccm": ("0.5.0", "0.6.1"),
    "sha1": "0.11.0",
    # The ring provider's ML-KEM-768 and ML-KEM-1024 (X25519MLKEM768, SecP384r1MLKEM1024): its
    # decapsulation key erases itself.
    "ml-kem": "0.3.8",
    "module-lattice": "0.2.7",
    "openssl-sys": "0.9.118",
    "openssl-src": "300.6.1+3.6.3",
}


def resolved() -> dict[str, set[str]]:
    out = subprocess.run(
        [
            "cargo",
            "tree",
            "--quiet",
            "--package",
            "rtci-crypto",
            "--features",
            "crypto-aws-lc-rs,vendored-openssl",
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--target",
            "all",
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    versions: dict[str, set[str]] = {}
    for line in out.splitlines():
        m = re.match(r"^(\S+) v(\S+)", line)
        if m:
            versions.setdefault(m.group(1), set()).add(m.group(2))
    return versions


def main() -> int:
    versions = resolved()
    doc = (ROOT / "docs/key-erasure.md").read_text(encoding="utf-8")
    errors = []
    for name, cited in CITED.items():
        wanted = {cited} if isinstance(cited, str) else set(cited)
        version = ", ".join(sorted(wanted))
        found = versions.get(name)
        if not found:
            errors.append(f"{name}: not in rtci-crypto's dependency graph (cited {version})")
        elif found != wanted:
            errors.append(
                f"{name}: resolves to {', '.join(sorted(found))}, the erasure evidence cites "
                f"{version}: re-read its release points (docs/releasing.md, \"Before\")"
            )
        for one in sorted(wanted):
            if f"`{name}` {one}" not in doc:
                errors.append(f"docs/key-erasure.md does not cite `{name}` {one}")
    for error in errors:
        print(f"check-provider-versions: {error}")
    if not errors:
        print(f"check-provider-versions: {len(CITED)} providers at the cited versions")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
