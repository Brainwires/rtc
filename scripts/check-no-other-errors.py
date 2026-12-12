#!/usr/bin/env python3
"""Guard against re-introducing catch-all ``Other(...)`` error variants (issue #110).

Every public error enum in the workspace must use typed variants and genuine ``#[source]``
chains rather than stringly catch-all ``Other(String)`` / ``Other*Err(String)`` variants.

Checks:
1. No ``pub enum *Error*`` in any tracked workspace Rust source declares an ``Other(`` or
   ``Other*Err(`` variant.
2. No ``Error::Other`` reference appears anywhere in tracked workspace ``.rs`` files.

Usage: ``python3 scripts/check-no-other-errors.py``.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ENUM_HEADER_RE = re.compile(r"^\s*pub\s+enum\s+([A-Za-z0-9_]*Error[A-Za-z0-9_]*)\b")
OTHER_VARIANT_RE = re.compile(r"^\s*(Other(?:[A-Za-z0-9_]*Err)?)\s*(?:\(|\{)")
ERROR_OTHER_CALL_RE = re.compile(r"\bError::Other\b")


def tracked_rust_files() -> list[Path]:
    """Return tracked workspace .rs files (excluding target/ and fuzz/ build artifacts)."""
    try:
        listed = subprocess.run(
            ["git", "ls-files", "--", "*.rs"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
        files = [ROOT / p for p in listed]
    except (OSError, subprocess.CalledProcessError):
        files = [p for p in ROOT.rglob("*.rs") if "target" not in p.parts]
    return sorted(p for p in files if p.is_file() and "target" not in p.parts)


def strip_line_comment(line: str) -> str:
    idx = line.find("//")
    return line if idx == -1 else line[:idx]


def check_file(path: Path) -> list[str]:
    violations: list[str] = []
    rel = path.relative_to(ROOT)
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()

    in_error_enum: str | None = None
    brace_depth = 0

    for lineno, raw_line in enumerate(lines, start=1):
        code = strip_line_comment(raw_line)
        if ERROR_OTHER_CALL_RE.search(code):
            violations.append(f"{rel}:{lineno}: forbidden `Error::Other` usage: {raw_line.strip()}")

        if in_error_enum is None:
            m = ENUM_HEADER_RE.match(code)
            if m:
                in_error_enum = m.group(1)
                brace_depth = code.count("{") - code.count("}")
                if brace_depth <= 0 and "{" in code:
                    in_error_enum = None
                    brace_depth = 0
                continue
        else:
            if brace_depth == 1:
                vm = OTHER_VARIANT_RE.match(code)
                if vm:
                    violations.append(
                        f"{rel}:{lineno}: public error enum `{in_error_enum}` defines forbidden "
                        f"catch-all variant `{vm.group(1)}`"
                    )
            brace_depth += code.count("{") - code.count("}")
            if brace_depth <= 0:
                in_error_enum = None
                brace_depth = 0

    return violations


def main() -> int:
    files = tracked_rust_files()
    # Also scan untracked .rs files in workspace crates (e.g. newly added error.rs before git add)
    seen = set(files)
    for p in ROOT.rglob("*.rs"):
        if "target" in p.parts or ".git" in p.parts:
            continue
        if p not in seen and p.is_file():
            files.append(p)
            seen.add(p)

    violations: list[str] = []
    for path in sorted(files):
        violations.extend(check_file(path))

    if violations:
        print("check-no-other-errors: forbidden catch-all Other errors found:", file=sys.stderr)
        for v in violations:
            print(f"  {v}", file=sys.stderr)
        return 1

    print(f"check-no-other-errors: OK ({len(files)} Rust files checked, 0 violations)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
