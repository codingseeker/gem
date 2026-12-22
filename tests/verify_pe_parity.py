#!/usr/bin/env python3
"""Verify GEM PE triage parity against Python `pefile` on generated fixtures.

Compares `imphash`, `rich_hash_md5`, overlay start offset, and overlay size from
`gem inspect --json` (`pe_triage`) with `pefile` for every generated
`fixtures/binaries/pe_*.exe` sample.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "fixtures" / "binaries"


def install_hint() -> str:
    return (
        "The Python `pefile` module is required for parity verification.\n"
        "Install it and run this script again:\n"
        "  python3 -m pip install pefile\n"
        "  python3 tests/verify_pe_parity.py\n"
        "If you must keep it isolated, install into a virtual environment or\n"
        "temporary target and expose it through PYTHONPATH."
    )


def find_gem() -> Path:
    candidates: list[Path] = []
    if env_bin := os.environ.get("GEM_BIN"):
        candidates.append(Path(env_bin))
    candidates.extend(
        [
            ROOT / "target" / "debug" / "gem",
            ROOT / "target" / "release" / "gem",
        ]
    )
    for candidate in candidates:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    sys.stderr.write(
        "Could not find a built `gem` binary. Build it first:\n"
        "  cargo build -p gem-cli\n"
        "or set GEM_BIN=/path/to/gem.\n"
    )
    raise SystemExit(2)


def main() -> int:
    try:
        import pefile  # type: ignore[import-not-found]
    except ImportError:
        sys.stderr.write(install_hint() + "\n")
        return 2

    gem = find_gem()
    fixtures = sorted(FIXTURE_DIR.glob("pe_*.exe"))
    if not fixtures:
        sys.stderr.write(
            f"No generated PE fixtures found in {FIXTURE_DIR}. Run ./fixtures/build.sh first.\n"
        )
        return 2

    failures: list[str] = []
    for fixture in fixtures:
        proc = subprocess.run(
            [str(gem), "inspect", "--json", str(fixture)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0:
            failures.append(
                f"{fixture.name}: gem inspect failed ({proc.returncode}): {proc.stderr.strip()}"
            )
            continue
        try:
            report = json.loads(proc.stdout)
        except json.JSONDecodeError as error:
            failures.append(f"{fixture.name}: invalid JSON from gem: {error}")
            continue
        triage = report.get("pe_triage")
        if not isinstance(triage, dict):
            failures.append(f"{fixture.name}: missing pe_triage object")
            continue

        try:
            pe = pefile.PE(str(fixture))
        except Exception as error:  # pefile raises several exception types
            failures.append(
                f"{fixture.name}: pefile could not parse fixture: {type(error).__name__}: {error}"
            )
            continue

        expected_imphash = pe.get_imphash() or None
        expected_rich = pe.get_rich_header_hash("md5") or None
        expected_overlay_offset = pe.get_overlay_data_start_offset()
        overlay_bytes = pe.get_overlay()
        expected_overlay_size = len(overlay_bytes) if overlay_bytes is not None else None
        pe.close()

        rich = triage.get("rich_header")
        actual_rich = rich.get("rich_hash_md5") if isinstance(rich, dict) else None
        overlay = triage.get("overlay")
        actual_overlay_offset = overlay.get("offset") if isinstance(overlay, dict) else None
        actual_overlay_size = overlay.get("size") if isinstance(overlay, dict) else None

        comparisons = [
            ("imphash", expected_imphash, triage.get("imphash")),
            ("rich_hash_md5", expected_rich, actual_rich),
            ("overlay_offset", expected_overlay_offset, actual_overlay_offset),
            ("overlay_size", expected_overlay_size, actual_overlay_size),
        ]
        mismatches = [
            f"{field}: expected {expected!r}, got {actual!r}"
            for field, expected, actual in comparisons
            if expected != actual
        ]
        if mismatches:
            failures.append(f"{fixture.name}: " + "; ".join(mismatches))
        else:
            print(
                f"ok {fixture.name}: imphash={expected_imphash} "
                f"rich_hash_md5={expected_rich} "
                f"overlay={expected_overlay_offset}:{expected_overlay_size}"
            )

    if failures:
        print("\nPE parity failures:", file=sys.stderr)
        for failure in failures:
            print(f"  - {failure}", file=sys.stderr)
        return 1
    print(f"pefile parity ok for {len(fixtures)} generated PE fixtures")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
