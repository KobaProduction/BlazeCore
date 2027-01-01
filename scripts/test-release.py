"""Exercise packaging and the real release script without writing to GitHub."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import subprocess
import tempfile
import unittest

from release_assets import RELEASE_TARGETS, members, read_payload

ROOT = Path(__file__).resolve().parents[1]
SHA = "a" * 40


class ReleaseInputTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.git("init", "-q", "-b", "master")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.invalid")
        self.source = self.commit("src/lib.rs")

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, text=True).strip()

    def commit(self, *names):
        for name in names:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a") as stream:
                stream.write("test\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "test")
        return self.git("rev-parse", "HEAD")

    def policy(self, mode, base, tip, checkout=None):
        output = subprocess.check_output(
            [sys.executable, ROOT / "scripts/release_inputs.py", mode, base, tip],
            cwd=checkout or self.root, text=True,
        )
        return output.strip()

    def test_workflow_uses_the_same_release_paths(self):
        from release_inputs import PATHS

        workflow = (ROOT / ".github/workflows/build.yml").read_text()
        expected = "".join(f"      - '{path}'\n" for path in PATHS)
        self.assertIn(f"    paths:\n{expected}  workflow_dispatch:", workflow)

    def test_docs_ci_and_tests_do_not_release(self):
        tip = self.commit(
            "docs/src/content/docs/zh-cn/operations/management-api.md", "docs/package.json",
            "README.md", "CHANGELOG.md", ".github/workflows/build.yml", "scripts/test-release.py",
            "src/tests.rs", "src/foo/tests/a.rs", "src/foo/bar_tests.rs", "src/foo/bar_tests/a.rs",
            "vendor/h2/README.md", "vendor/h2/tests/a.rs", "tests/integration.rs", "examples/a.json",
        )
        self.assertEqual(self.policy("changed", self.source, tip), "changed=false")

    def test_runtime_changes_include_mixed_pushes_and_removals(self):
        for path in [
            "src/lib.rs", "src/xhttp/browser.html", "src/domain/Cargo.toml",
            "vendor/h2/src/lib.rs", "Cargo.lock", "Cargo.toml", "build.rs",
            ".cargo/config.toml", "rust-toolchain.toml", "THIRD_PARTY_NOTICES.md",
        ]:
            with self.subTest(path=path):
                before = self.git("rev-parse", "HEAD")
                tip = self.commit("docs/a.md", path)
                self.assertEqual(self.policy("changed", before, tip), "changed=true")
        self.git("mv", "src/lib.rs", "docs/removed.md")
        self.assertEqual(self.policy("changed", tip, self.commit("README.md")), "changed=true")

    def test_publication_survives_only_non_source_commits(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        checkout = Path(tmp.name) / "checkout"
        self.git("clone", "-q", "--depth=1", self.root.as_uri(), str(checkout))
        docs = self.commit("docs/a.md")
        self.assertEqual(self.policy("current", self.source, docs, checkout), "true")
        code = self.commit("src/lib.rs")
        self.assertEqual(self.policy("current", self.source, code, checkout), "false")
        self.git("revert", "--no-edit", "HEAD")
        reverted = self.git("rev-parse", "HEAD")
        self.assertEqual(self.policy("current", self.source, reverted, checkout), "false")
        self.assertEqual(self.policy("current", docs, self.source, checkout), "false")


class ReleaseTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.archives = self.root / "release-artifacts"
        self.archives.mkdir()

    def test_inventory(self) -> None:
        for target, name in RELEASE_TARGETS.items():
            binary = self.root / members(name)[0]
            binary.write_bytes(target.encode())
            subprocess.run([
                sys.executable, "scripts/package-release.py", target, str(binary), str(self.archives)
            ], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)
            self.assertEqual(read_payload(self.archives / name), target.encode())
        self.assertEqual({entry.name for entry in self.archives.iterdir()}, {
            "blazecore-windows-amd64.zip", "blazecore-windows-arm64.zip",
            "blazecore-linux-amd64.tar.gz", "blazecore-linux-arm64.tar.gz",
            "blazecore-android-arm64.zip", "blazecore-android-armv7.zip",
        })

    def publish(self, scenario: str, stable: bool = False) -> list[str]:
        scripts = self.root / "scripts"
        scripts.mkdir()
        shutil.copy(ROOT / "scripts/release_assets.py", scripts)
        script = (ROOT / "scripts/publish-release.sh").read_text()
        (scripts / "publish-release.sh").write_bytes(script.encode())
        assets = []
        for name in RELEASE_TARGETS.values():
            data = name.encode()
            (self.archives / name).write_bytes(data)
            assets.append(dict(name=name, state="uploaded", size=len(data),
                               digest="sha256:" + hashlib.sha256(data).hexdigest()))
        if scenario == "missing":
            assets.pop()
        if scenario == "corrupt":
            assets[0]["digest"] = "sha256:" + "0" * 64
        (self.root / "assets").write_text(json.dumps(assets))
        current = dict(id=9, name="BlazeCore Nightly 0.9", tag_name="v0.9",
                       target_commitish=SHA, prerelease=True, draft=False)
        old = dict(current, id=1, tag_name="nightly-0.1.1", target_commitish="b" * 40)
        releases = [old, dict(old, id=2, tag_name="v0.2", prerelease=False),
                    dict(old, id=3, tag_name="v0.3", draft=True)]
        if scenario == "repeat" or (stable and scenario != "absent"):
            releases.append(current)
        if scenario == "stale":
            releases.append(dict(current, tag_name="v0.10"))
        (self.root / "releases").write_text(json.dumps(releases))
        (self.root / "old").write_text(json.dumps(old))
        (self.root / "current").write_text(json.dumps(current))
        fake = self.root / "gh"
        fake.write_bytes(b"""#!/bin/bash
set -eu
case "$*" in
    "api --paginate "*".draft) | .id") echo 9 ;;
    "api --paginate "*) jq -c '.[]' releases ;;
    "api "*/branches/*) echo "$GITHUB_SHA" ;;
    "api "*/git/matching-refs/*) if [[ "$SCENARIO" == repeat ]]; then echo "$GITHUB_SHA"; fi ;;
    "api "*/git/ref/*) echo "$GITHUB_SHA" ;;
    "api "*/releases/9/assets) cat assets ;;
    "api "*/releases/9) cat current ;;
    "api "*/releases/1) cat old ;;
    "release "*) echo "$*" >> writes ;;
    *) echo "Unexpected command: $*" >&2; exit 1 ;;
esac
""")
        fake.chmod(0o755)
        env = dict(os.environ, SCENARIO=scenario, PATH=f"{self.root}:{os.environ['PATH']}", GITHUB_SHA=SHA,
                   GITHUB_OUTPUT=str(self.root / "outputs"), GITHUB_REPOSITORY="fixture/core",
                   GITHUB_SERVER_URL="https://example.invalid", GITHUB_RUN_NUMBER="9",
                   STABLE_RELEASE=str(stable).lower(), RELEASE_TAG="v0.9", RELEASE_VERSION="0.9")
        result = subprocess.run(["bash", "scripts/publish-release.sh"], cwd=self.root, env=env,
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode == 0, scenario in {"ok", "stale", "repeat"}, result.stderr)
        writes = self.root / "writes"
        return writes.read_text().splitlines() if writes.exists() else []

    def test_rotation(self) -> None:
        writes = self.publish("ok")
        self.assertEqual(sum("release upload" in line for line in writes), len(RELEASE_TARGETS))
        self.assertIn("--draft=false", writes[-2])
        self.assertEqual([line for line in writes if "release delete" in line],
                         ["release delete nightly-0.1.1 --yes --cleanup-tag"])

    def test_repeat(self) -> None:
        self.assertEqual(self.publish("repeat"), ["release delete nightly-0.1.1 --yes --cleanup-tag"])

    def test_stale_run(self) -> None:
        self.assertEqual(self.publish("stale"), [])

    def test_corrupt_upload(self) -> None:
        self.assertFalse(any("delete" in line or "edit" in line for line in self.publish("corrupt")))

    def test_promotion(self) -> None:
        writes = self.publish("ok", stable=True)
        self.assertEqual(len(writes), 1)
        self.assertIn("release edit v0.9 --prerelease=false", writes[0])

    def test_incomplete_promotion(self) -> None:
        self.assertEqual(self.publish("missing", stable=True), [])

    def test_absent_promotion(self) -> None:
        self.assertEqual(self.publish("absent", stable=True), [])


if __name__ == "__main__":
    unittest.main()
