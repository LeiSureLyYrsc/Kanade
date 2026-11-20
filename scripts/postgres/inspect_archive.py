"""
Read-only audit of the pinned portable PostgreSQL archive.

Opens the already-downloaded archive, recomputes SHA-256 for the pinned core
members and prints the archive-level facts (root, entries, uncompressed bytes,
build manifest source tag/commit). Does not extract, does not execute.

Usage:
    D:\\Dev\\Python312\\python.exe inspect_archive.py [path-to-archive]

Exit code 0 when every pinned member matches pg_toolchain.json.
"""

import hashlib
import json
import os
import struct
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PIN_FILE = os.path.join(HERE, "pg_toolchain.json")


def pe_machine(data: bytes):
    if data[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        return None
    return struct.unpack_from("<H", data, pe + 4)[0]


def main() -> int:
    with open(PIN_FILE, "r", encoding="utf-8") as fh:
        pins = json.load(fh)
    sel = pins["selected"]

    archive = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        pins["policy"]["downloads_dir"], sel["asset_name"]
    )
    print(f"archive : {archive}")
    if not os.path.isfile(archive):
        print("ERROR   : archive missing")
        return 2

    size = os.path.getsize(archive)
    with open(archive, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    print(f"size    : {size} (expected {sel['asset_size']})")
    print(f"sha256  : {digest}")
    print(f"expected: {sel['asset_sha256']}")
    if size != sel["asset_size"] or digest != sel["asset_sha256"]:
        print("RESULT  : FAIL (archive identity)")
        return 1

    zf = zipfile.ZipFile(archive)
    names = zf.namelist()
    root = names[0].split("/")[0]
    infos = [i for i in zf.infolist() if not i.is_dir()]
    print(f"root    : {root} (expected {sel['archive_root']})")
    print(f"entries : {len(names)} files: {len(infos)} bytes: {sum(i.file_size for i in infos)}")

    failures = []
    if root != sel["archive_root"]:
        failures.append("archive root mismatch")

    for rel, expected in sel["core_sha256"].items():
        member = f"{root}/{rel}"
        if member not in names:
            failures.append(f"missing {rel}")
            continue
        data = zf.read(member)
        got = hashlib.sha256(data).hexdigest()
        if len(data) != expected["size"] or got != expected["sha256"]:
            failures.append(f"mismatch {rel}")
            print(f"MISMATCH: {rel}")
        else:
            print(f"ok      : {rel}")
        if rel.endswith(".exe"):
            machine = pe_machine(data)
            if machine != 0x8664:
                failures.append(f"bad PE machine {rel}: {machine!r}")

    manifest = json.loads(zf.read(f"{root}/build-manifest.json"))
    src = manifest["source"]
    print(f"source  : {src['url']} {src['tag']} @ {src['commit']}")
    print(f"patches : {src['source_patches']} (empty expected)")
    print(f"vendor signature_verified: {src['signature_verified']}")
    if src["commit"] != sel["build"]["source_commit"]:
        failures.append("source commit drift")
    if src["source_patches"]:
        failures.append("vendor applied source patches")

    zf.close()

    if failures:
        print("RESULT  : FAIL")
        for f in failures:
            print(f"  - {f}")
        return 1
    print("RESULT  : PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
