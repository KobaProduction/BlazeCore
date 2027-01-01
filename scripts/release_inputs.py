"""Compare distribution inputs for push gating and in-flight Nightly publication."""

import argparse
import re
import subprocess

# The workflow filters before allocating a runner. Keep these globs disjoint
# from the exclusions so Git pathspecs and Actions agree on their precedence.
PATHS = (
    "src/**",
    "vendor/**",
    "!**/tests.rs",
    "!**/tests/**",
    "!**/*_tests.rs",
    "!**/*_tests/**",
    "!**/test.rs",
    "!**/test/**",
    "!**/test_support.rs",
    "!src/ip_stack/test_gate.rs",
    "!src/h2mux/test_io.rs",
    "!src/**/*.md",
    "!vendor/**/*.md",
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    ".cargo/**",
    "rust-toolchain.toml",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "licenses/**",
)
SPECS = [
    ":(exclude,glob)" + path[1:] if path.startswith("!") else ":(glob)" + path
    for path in PATHS
]


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def changed(before, after):
    if before == "0" * 40:
        # A newly created branch has no previous tree.
        before = subprocess.check_output(
            ["git", "hash-object", "-t", "tree", "--stdin"], input=b""
        ).decode().strip()
    return bool(git("diff", "--no-renames", "--name-only", before, after, "--", *SPECS))


def current(candidate, head):
    if candidate == head:
        return True
    # The publication checkout can be shallow. Fetch only the observed tip,
    # never check it out or execute its contents in a privileged job.
    git("fetch", "--no-tags", "origin", head)
    ancestry = subprocess.run(["git", "merge-base", "--is-ancestor", candidate, head])
    if ancestry.returncode == 1:
        return False
    ancestry.check_returncode()
    # An intervening source push owns publication, even after a later revert.
    return not git("rev-list", "-1", "--full-history", f"{candidate}..{head}", "--", *SPECS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["changed", "current"])
    parser.add_argument("base")
    parser.add_argument("tip")
    args = parser.parse_args()
    if not all(re.fullmatch("[0-9a-f]{40}", sha) for sha in (args.base, args.tip)):
        parser.error("expected full commit IDs")
    if args.mode == "changed":
        print("changed=" + str(changed(args.base, args.tip)).lower())
    else:
        print(str(current(args.base, args.tip)).lower())


if __name__ == "__main__":
    main()
