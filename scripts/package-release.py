#!/usr/bin/env python3
"""Package a native release for one target."""

import argparse
import gzip
import io
from pathlib import Path
import subprocess
import tarfile
import zipfile

from release_assets import TARGETS, members


def git(*args):
    return subprocess.check_output(["git", *args])


def add_file(archive, name, contents, timestamp, mode):
    info = tarfile.TarInfo(name)
    info.size = len(contents)
    info.mtime = timestamp
    info.mode = mode
    archive.addfile(info, io.BytesIO(contents))


def package(binary: Path, output: Path) -> None:
    timestamp = int(git("show", "-s", "--format=%ct", "HEAD"))
    expected = members(output.name)
    if binary.name != expected[0] or not binary.stat().st_size:
        raise ValueError(f"Wrong payload {binary} for {output}")
    if output.suffix == ".zip":
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for name in expected:
                source = binary if name == binary.name else Path("include") / name
                info = zipfile.ZipInfo(name)
                archive.writestr(info, source.read_bytes(), compress_type=zipfile.ZIP_DEFLATED)
        return
    with output.open("wb") as file, gzip.GzipFile(
        filename="", fileobj=file, mode="wb", mtime=timestamp
    ) as compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
        add_file(archive, binary.name, binary.read_bytes(), timestamp, 0o755)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("binary", type=Path)
    parser.add_argument("output", type=Path)
    options = parser.parse_args()
    options.output.mkdir(parents=True, exist_ok=True)
    path = options.output / TARGETS[options.target]
    package(options.binary, path)
    print(path)
