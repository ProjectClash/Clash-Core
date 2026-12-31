#!/usr/bin/env python3
"""pack.py DIRECTORY ZIP: packs a directory so that the same files always give the same archive."""

import sys
import zipfile
from pathlib import Path

source, target = map(Path, sys.argv[1:])
files = sorted(path for path in source.rglob("*") if not path.is_dir())
if not files:
    sys.exit(f"pack: {source} is empty")
with zipfile.ZipFile(target, "w") as archive:
    for path in files:
        if path.is_symlink():
            sys.exit(f"pack: {path} is a symbolic link")
        entry = zipfile.ZipInfo(f"{source.name}/{path.relative_to(source).as_posix()}", (1980, 1, 1, 0, 0, 0))
        entry.create_system = 3
        entry.external_attr = 0o100644 << 16
        entry.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(entry, path.read_bytes(), compresslevel=9)
