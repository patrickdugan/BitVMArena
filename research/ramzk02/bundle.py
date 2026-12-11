#!/usr/bin/env python3
"""Bundle the RAMZK-02 Arena evidence gate and exact upstream receipt copies."""

import argparse
import gzip
from hashlib import sha256
import io
from pathlib import Path
import tarfile

HERE = Path(__file__).resolve().parent
ARCHIVE = HERE / "bundle/ramzk02-arena.tar.gz"
CHECKSUM = ARCHIVE.with_suffix(ARCHIVE.suffix + ".sha256")


def build():
    paths = [p for p in HERE.rglob("*") if p.is_file() and
             (p.suffix in (".py", ".md", ".json") or p.name == ".gitignore")
             and "bundle" not in p.relative_to(HERE).parts and "__pycache__" not in p.parts]
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path in sorted(paths):
            if path.is_symlink():
                raise ValueError("bundle sources must be ordinary files")
            data = path.read_bytes()
            info = tarfile.TarInfo("BitVMArena/research/ramzk02/" + path.relative_to(HERE).as_posix())
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    output = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0, compresslevel=9) as zipped:
        zipped.write(raw.getvalue())
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true")
    group.add_argument("--check", action="store_true")
    args = parser.parse_args()
    expected = build()
    if args.write:
        ARCHIVE.parent.mkdir(parents=True, exist_ok=True)
        ARCHIVE.write_bytes(expected)
        CHECKSUM.write_text(sha256(expected).hexdigest() + "  " + ARCHIVE.name + "\n")
    else:
        actual = ARCHIVE.read_bytes()
        if gzip.decompress(actual) != gzip.decompress(expected):
            raise SystemExit("Arena RAMZK-02 bundle content mismatch")
        if CHECKSUM.read_text() != sha256(actual).hexdigest() + "  " + ARCHIVE.name + "\n":
            raise SystemExit("Arena RAMZK-02 bundle checksum mismatch")
    print(sha256(ARCHIVE.read_bytes()).hexdigest() + "  " + ARCHIVE.name)


if __name__ == "__main__":
    main()
