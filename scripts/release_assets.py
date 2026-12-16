"""Shared release inventory and archive integrity checks."""

from pathlib import Path
import tarfile
import zipfile

TARGETS = {
    "x86_64-pc-windows-msvc": "blazecore-windows-amd64.zip",
    "aarch64-pc-windows-msvc": "blazecore-windows-arm64.zip",
    "x86_64-unknown-linux-gnu": "blazecore-linux-amd64.tar.gz",
    "aarch64-unknown-linux-gnu": "blazecore-linux-arm64.tar.gz",
    "x86_64-apple-darwin": "blazecore-macos-amd64.tar.gz",
    "aarch64-apple-darwin": "blazecore-macos-arm64.tar.gz",
    "aarch64-linux-android": "blazecore-android-arm64.zip",
    "armv7-linux-androideabi": "blazecore-android-armv7.zip",
    "aarch64-apple-ios": "blazecore-ios-arm64.zip",
}


# Keep manual Apple packaging available while CI skips Apple runners.
RELEASE_TARGETS = {target: name for target, name in TARGETS.items() if "-apple-" not in target}


class ArchiveError(ValueError):
    pass


def members(name: str) -> list[str]:
    if name not in TARGETS.values():
        raise ArchiveError(f"Unknown archive {name}")
    if "-ios-" in name:
        return ["libblazecore.a", "blazecore.h"]
    if "-android-" in name:
        return ["libblazecore.so"]
    return ["blazecore.exe" if "-windows-" in name else "blazecore"]


def read_payload(path: Path) -> bytes:
    expected = members(path.name)
    if path.suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            if archive.namelist() != expected:
                raise ArchiveError(f"Unexpected files in {path}")
            if len(expected) == 2 and archive.read(expected[1]) != Path("include/blazecore.h").read_bytes():
                raise ArchiveError(f"Wrong iOS header in {path}")
            return archive.read(expected[0])
    with tarfile.open(path, "r:gz") as archive:
        if archive.getnames() != expected:
            raise ArchiveError(f"Unexpected files in {path}")
        info = archive.getmember(expected[0])
        if not info.isfile() or not info.mode & 0o111:
            raise ArchiveError(f"Missing executable in {path}")
        return archive.extractfile(info).read()


if __name__ == "__main__":
    print(*RELEASE_TARGETS.values(), sep="\n")
