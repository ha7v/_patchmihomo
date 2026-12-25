#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check every named ELF UND symbol against the device and optional DDK exports."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys


BASELINE = Path(__file__).resolve().parents[1] / "tests/baselines/op13-gki66-kmi.txt"


def read_exports(path, *, symvers=False):
    exports = set()
    with path.open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            fields = line.partition("#")[0].split()
            if not fields:
                continue
            if symvers:
                if len(fields) < 4 or not fields[0].startswith("0x"):
                    raise ValueError(f"{path}:{number}: invalid Module.symvers entry")
                # A symbol provided only by another .ko is not built in.
                if Path(fields[2]).name == "vmlinux":
                    exports.add(fields[1])
            elif len(fields) == 1:
                exports.add(fields[0])
            else:
                raise ValueError(f"{path}:{number}: expected one symbol per line")
    if not exports:
        raise ValueError(f"{path}: no built-in exports found")
    return exports


def undefined_symbols(module, readelf):
    result = subprocess.run(
        [readelf, "-Ws", str(module.absolute())],
        env={**os.environ, "LC_ALL": "C"},
        capture_output=True,
        text=True,
    )
    if result.returncode or result.stderr.strip():
        raise ValueError(f"{module}: {readelf} failed: {result.stderr.strip()}")
    if "Symbol table '.symtab'" not in result.stdout:
        raise ValueError(f"{module}: missing .symtab (stripped or not a module?)")

    imports = set()
    for line in result.stdout.splitlines():
        # Num: Value Size Type Bind Vis [Other] Ndx Name. Include WEAK imports.
        fields = line.split()
        if len(fields) < 7 or "UND" not in fields[6:]:
            continue
        index = fields.index("UND", 6)
        if len(fields) == index + 1 and fields[0] == "0:":
            continue  # ELF STN_UNDEF, not an external reference
        if len(fields) != index + 2:
            raise ValueError(f"{module}: malformed UND entry: {line.strip()}")
        imports.add(fields[index + 1])
    if not imports:
        raise ValueError(f"{module}: no named UND symbols; refusing an empty audit")
    return imports


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("modules", nargs="+", type=Path, metavar="MODULE.ko")
    parser.add_argument(
        "--allowlist", type=Path, default=BASELINE,
        help="one export per line (default: OP13 GKI 6.6 snapshot)",
    )
    parser.add_argument("--symvers", type=Path, help="also require DDK vmlinux exports")
    parser.add_argument("--readelf", default=shutil.which("readelf") or "llvm-readelf")
    args = parser.parse_args()

    try:
        checks = [(args.allowlist, read_exports(args.allowlist))]
        if args.symvers:
            checks.append((args.symvers, read_exports(args.symvers, symvers=True)))
        failed = False
        for module in args.modules:
            imports = undefined_symbols(module, args.readelf)
            print(f"{module}: {len(imports)} unique UND symbols")
            for source, exports in checks:
                missing = sorted(imports - exports)
                if missing:
                    failed = True
                    print(f"{module}: not in {source}: {', '.join(missing)}", file=sys.stderr)
    except (OSError, ValueError) as error:
        print(f"KMI audit error: {error}", file=sys.stderr)
        return 2
    if failed:
        return 1
    print(f"KMI audit passed for {len(args.modules)} module(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
