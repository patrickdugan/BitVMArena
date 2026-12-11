#!/usr/bin/env python3
"""Verify the pinned source revision and content hashes before replay."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", type=Path, required=True)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    record = json.loads((here / "UPSTREAM.json").read_text())
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=args.upstream, text=True).strip()
    if actual != record["commit"]:
        raise SystemExit("upstream commit mismatch")
    for relative, digest in record["upstream_sha256"].items():
        if sha256((args.upstream / relative).read_bytes()).hexdigest() != digest:
            raise SystemExit("upstream content mismatch: " + relative)
    for relative, digest in record["arena_dependency_sha256"].items():
        if sha256((here.parents[1] / relative).read_bytes()).hexdigest() != digest:
            raise SystemExit("Arena IR dependency mismatch: " + relative)
    print("verified upstream commit, source manifest, archive and Arena IR dependencies")


if __name__ == "__main__":
    main()
