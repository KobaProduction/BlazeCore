#!/usr/bin/env python3
"""Checks that release artifacts reproduce the repository's dependency notices."""

import argparse
from pathlib import Path
from release_assets import RELEASE_TARGETS, read_payload

ROOT = Path(__file__).resolve().parents[1]


def expected_notices():
    paths = [ROOT / "LICENSE", ROOT / "THIRD_PARTY_NOTICES.md", *sorted((ROOT / "licenses").iterdir())]
    return {path.relative_to(ROOT).as_posix(): path.read_bytes() for path in paths}


def check(artifact: Path) -> None:
    payload = read_payload(artifact)
    for name, contents in expected_notices().items():
        block = f"\n=== {name} ===\n".encode() + contents
        if block not in payload:
            raise ValueError(f"{artifact}: missing or incorrect {name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path, help="release archive or complete release directory")
    path = parser.parse_args().artifact
    if path.is_dir():
        if {item.name for item in path.iterdir()} != set(RELEASE_TARGETS.values()):
            raise ValueError(f"Expected exactly {len(RELEASE_TARGETS)} release archives")
        for name in RELEASE_TARGETS.values():
            check(path / name)
    else:
        check(path)
