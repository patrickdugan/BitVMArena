#!/usr/bin/env python3
"""Build or verify deterministic cross-platform reproducibility tarball for RAMZK-06 companion.

Sorts all archive entries strictly by POSIX-relative path strings (`as_posix()`) so
Windows and Linux produce byte-identical tar.gz archives and SHA-256 digests.
"""

from __future__ import annotations

import argparse
import gzip
from hashlib import sha256
import io
from pathlib import Path
import tarfile

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE / "bundle" / "ramzk06-arena.tar.gz"
CHECKSUM = ARCHIVE.with_suffix(ARCHIVE.suffix + ".sha256")


def collect_paths() -> list[Path]:
    paths: list[Path] = []
    for path in HERE.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(HERE).parts
        if "__pycache__" in rel_parts or "bundle" in rel_parts:
            continue
        if path.suffix in (".py", ".md", ".json", ".sha256"):
            paths.append(path)
    return sorted(paths, key=lambda p: p.relative_to(HERE).as_posix())


def build() -> bytes:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as archive:
        for path in collect_paths():
            if path.is_symlink():
                raise ValueError("bundle sources must be ordinary files")
            data = path.read_bytes()
            info = tarfile.TarInfo("RAMZK06-ARENA/research/ramzk06/" + path.relative_to(HERE).as_posix())
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            archive.addfile(info, io.BytesIO(data))

    output = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0, compresslevel=9) as zipped:
        zipped.write(raw.getvalue())
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--check", action="store_true")
    args = parser.parse_args()

    content = build()
    if args.write:
        ARCHIVE.parent.mkdir(parents=True, exist_ok=True)
        ARCHIVE.write_bytes(content)
        CHECKSUM.write_text(
            sha256(content).hexdigest() + "  " + ARCHIVE.name + "\n",
            encoding="utf-8",
            newline="\n",
        )
    else:
        actual = ARCHIVE.read_bytes()
        if gzip.decompress(actual) != gzip.decompress(content):
            raise SystemExit("RAMZK-06 companion bundle content mismatch")
        expected_line = sha256(actual).hexdigest() + "  " + ARCHIVE.name + "\n"
        if CHECKSUM.read_text(encoding="utf-8") != expected_line:
            raise SystemExit("RAMZK-06 companion bundle checksum mismatch")
    print(sha256(ARCHIVE.read_bytes()).hexdigest() + "  " + ARCHIVE.name)


if __name__ == "__main__":
    main()
