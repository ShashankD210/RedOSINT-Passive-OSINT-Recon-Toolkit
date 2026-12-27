"""Check PyPI for the first stable Pillow release containing the CVE fix."""

from __future__ import annotations

import json
import os
import re
import urllib.request

FIXED_VERSION = (13, 1, 0)
_STABLE_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)\Z")


def parse_stable_version(version: str) -> tuple[int, int, int] | None:
    """Return a numeric stable X.Y.Z version, rejecting prereleases."""
    match = _STABLE_VERSION.fullmatch(version)
    if match is None:
        return None
    return tuple(int(part) for part in match.groups())


def is_fixed_release(version: str) -> bool:
    """Whether a stable Pillow release meets the advisory's fixed threshold."""
    parsed = parse_stable_version(version)
    return parsed is not None and parsed >= FIXED_VERSION


def main() -> None:
    request = urllib.request.Request(
        "https://pypi.org/pypi/Pillow/json",
        headers={"User-Agent": "RedOSINT-Pillow-security-watch/1.1"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        release = json.load(response)

    version = release["info"]["version"]
    if parse_stable_version(version) is None:
        raise ValueError(f"PyPI returned an unexpected non-stable version: {version!r}")

    fixed = is_fixed_release(version)
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        raise RuntimeError("GITHUB_OUTPUT is required when running in GitHub Actions")

    with open(output_path, "a", encoding="utf-8") as output:
        output.write(f"version={version}\n")
        output.write(f"fixed={'true' if fixed else 'false'}\n")

    print(f"Latest stable Pillow: {version}; advisory fix threshold reached: {fixed}")


if __name__ == "__main__":
    main()
