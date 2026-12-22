#!/usr/bin/env python3
"""Works out the version of the next release for .github/workflows/release.yml.

Every release adds 0.0.1 to the newest published one: v0.1.1, v0.1.2, v0.1.3...
To start a new series, raise `version` in the root Cargo.toml (for example to
0.2.0) or publish an explicit tag; the next releases count on from there.
"""

import argparse
import re
import subprocess
from pathlib import Path

TAG = re.compile(r"v(\d+)\.(\d+)\.(\d+)(?:-([a-z]+)(?:\.(\d+))?)?")
PRERELEASE = {"alpha", "beta", "rc"}


def parse(tag):
    """Returns ((major, minor, patch), is_prerelease), or None for any other tag."""
    match = TAG.fullmatch(tag)
    if not match:
        return None
    label = match[4]
    # Releases up to v0.1.0-build.14 carried a build number.
    if label and label != "build" and label not in PRERELEASE:
        return None
    return tuple(int(part) for part in match.groups()[:3]), label in PRERELEASE


def next_tag(tags, base_version):
    """The tag after the newest of `tags`, but never below `base_version`."""
    candidates = [tuple(int(part) for part in base_version.split("."))]
    for tag in tags:
        parsed = parse(tag)
        if parsed:
            (major, minor, patch), prerelease = parsed
            # v1.0.0-rc.1 is followed by v1.0.0 itself.
            candidates.append((major, minor, patch if prerelease else patch + 1))
    return "v{}.{}.{}".format(*max(candidates))


def workspace_version(manifest):
    """Reads `version` from [workspace.package]; the runner's Python has no tomllib."""
    match = re.search(
        r'^\[workspace\.package\]\n(?:(?!\[).*\n)*?version\s*=\s*"(\d+\.\d+\.\d+)"', manifest, re.M
    )
    if not match:
        raise SystemExit("error: no x.y.z version in [workspace.package] of Cargo.toml")
    return match[1]


def metadata(tag):
    parsed = parse(tag)
    if not parsed:
        raise SystemExit(f"error: '{tag}' is not a version tag such as v1.2.3 or v1.2.3-rc.1")
    core, prerelease = parsed
    major, minor, patch = core
    if minor > 999 or patch > 999:
        raise SystemExit(f"error: minor and patch in '{tag}' must not exceed 999")
    return {
        "tag": tag,
        "version": f"{major}.{minor}.{patch}",
        # Windows Installer compares only the first three parts.
        "msi_version": f"{major}.{minor}.{patch}.0",
        # In Debian versions "~" sorts a pre-release before the final one.
        "deb_version": tag[1:].replace("-", "~", 1) if prerelease else tag[1:],
        "android_version_code": major * 1_000_000 + minor * 1_000 + patch,
        "prerelease": "true" if prerelease else "false",
    }


def published_tags():
    listing = subprocess.run(
        ["git", "ls-remote", "--tags", "--refs", "origin"],
        check=True, capture_output=True, text=True,
    ).stdout
    return [line.rsplit("refs/tags/", 1)[1] for line in listing.splitlines()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", default="", help="publish exactly this tag instead of the next one")
    args = parser.parse_args()

    tag = args.tag.strip()
    if not tag:
        manifest = Path("Cargo.toml").read_text(encoding="utf-8")
        tag = next_tag(published_tags(), workspace_version(manifest))
    for name, value in metadata(tag).items():
        print(f"{name}={value}")


if __name__ == "__main__":
    main()
