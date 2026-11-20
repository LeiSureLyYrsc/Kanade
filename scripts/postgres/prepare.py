"""Prepare step: download (optionally), verify, extract. Never executes PostgreSQL.

This is the only runtime entry point kept for this host. It has no token, ACL,
job-object or process-launch code: it fetches the pinned archive, verifies its
SHA-256, extracts it under ``D:\\Github\\RemoteAPP\\.cache\\pg\\tools``, and
re-verifies every pinned member hash. It cannot start a database.

The PostgreSQL gate itself runs in the D-backed VM, not here.

Filesystem safety:
  * every destination must resolve onto D: with no reparse point in the chain;
  * zip-slip, absolute entry names and unexpected archive roots are rejected;
  * the extracted tree is scanned for reparse points and then hash-verified.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
PIN_FILE = os.path.join(HERE, "pg_toolchain.json")

CHUNK = 1 << 20


# --------------------------------------------------------------------------- #
# Pins
# --------------------------------------------------------------------------- #


def load_pins():
    with open(PIN_FILE, "r", encoding="utf-8") as fh:
        return json.load(fh)


def prefix_dir(pins):
    sel = pins["selected"]
    return os.path.join(pins["policy"]["tools_dir"], sel["id"], sel["archive_root"])


def bin_dir(pins):
    return os.path.join(prefix_dir(pins), "bin")


def sha256_file(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def resolve_on_d(path):
    """Absolute path on D: with no reparse point anywhere in the chain."""
    full = os.path.abspath(path)
    if not full.upper().startswith("D:\\"):
        raise RuntimeError(f"path is not on D: -> {full}")
    probe = full
    while True:
        if os.path.lexists(probe):
            if os.lstat(probe).st_file_attributes & 0x400:  # FILE_ATTRIBUTE_REPARSE_POINT
                raise RuntimeError(f"refusing reparse point on path chain -> {probe}")
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    return full


def verify_tree(pins):
    """Recompute every pinned member hash. No execution, no writes."""
    problems = []
    root = prefix_dir(pins)
    if not os.path.isdir(root):
        raise RuntimeError(f"tool tree not prepared: {root} (run: prepare -Download)")
    for rel, expected in pins["selected"]["core_sha256"].items():
        target = os.path.join(root, rel)
        if not os.path.isfile(target):
            problems.append(f"missing {rel}")
            continue
        if os.path.getsize(target) != expected["size"]:
            problems.append(f"size mismatch {rel}")
            continue
        if sha256_file(target) != expected["sha256"]:
            problems.append(f"sha256 mismatch {rel}")
    for exe in ("postgres.exe", "initdb.exe", "pg_ctl.exe", "psql.exe",
                "createdb.exe", "dropdb.exe"):
        if not os.path.isfile(os.path.join(bin_dir(pins), exe)):
            problems.append(f"missing binary {exe}")
    if problems:
        raise RuntimeError("PostgreSQL tree failed pin verification: " + "; ".join(problems))
    return True


# --------------------------------------------------------------------------- #
# Fetch / extract
# --------------------------------------------------------------------------- #


def download(pins):
    sel = pins["selected"]
    target = resolve_on_d(os.path.join(pins["policy"]["downloads_dir"], sel["asset_name"]))
    os.makedirs(resolve_on_d(pins["policy"]["downloads_dir"]), exist_ok=True)

    if os.path.isfile(target):
        if os.path.getsize(target) == sel["asset_size"] and sha256_file(target) == sel["asset_sha256"]:
            print("archive already present and pinned:", target)
            return target
        raise RuntimeError(f"existing archive failed verification: {target}")

    partial = resolve_on_d(target + ".partial")
    print("downloading", sel["asset_url"])
    with urllib.request.urlopen(sel["asset_url"], timeout=120) as response, open(partial, "xb") as out:
        shutil.copyfileobj(response, out, CHUNK)

    digest = sha256_file(partial)
    if digest != sel["asset_sha256"]:
        os.remove(partial)
        raise RuntimeError(f"download hash mismatch: got {digest}, expected {sel['asset_sha256']}")
    os.replace(partial, target)
    print("archive verified:", target)
    return target


def extract(pins):
    sel = pins["selected"]
    target = os.path.join(pins["policy"]["downloads_dir"], sel["asset_name"])
    if not os.path.isfile(target) or sha256_file(target) != sel["asset_sha256"]:
        raise RuntimeError("refusing to extract an unverified archive; run prepare -Download")

    version_root = resolve_on_d(os.path.join(pins["policy"]["tools_dir"], sel["id"]))
    if os.path.isdir(version_root):
        verify_tree(pins)
        print("verified existing extraction:", version_root)
        return
    os.makedirs(version_root, exist_ok=True)

    expected_root = sel["archive_root"]
    with zipfile.ZipFile(target) as archive:
        for entry in archive.infolist():
            name = entry.filename
            if not name:
                continue
            if name.startswith("/") or ":" in name or "\\" in name:
                raise RuntimeError(f"absolute entry in archive: {name}")
            parts = name.split("/")
            if ".." in parts:
                raise RuntimeError(f"entry escapes extraction root: {name}")
            if parts[0] != expected_root:
                raise RuntimeError(f"unexpected archive root {parts[0]!r}, expected {expected_root!r}")

            dest = os.path.abspath(os.path.join(version_root, *parts))
            if os.path.commonpath((dest, version_root)) != version_root:
                raise RuntimeError(f"entry would land outside the tool tree: {name}")

            if entry.is_dir():
                os.makedirs(dest, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with archive.open(entry) as src, open(dest, "wb") as out:
                shutil.copyfileobj(src, out, CHUNK)

    for root, dirs, files in os.walk(version_root):
        for name in list(dirs) + files:
            full = os.path.join(root, name)
            if os.lstat(full).st_file_attributes & 0x400:
                raise RuntimeError(f"extracted tree contains a reparse point: {full}")

    print("extracted to:", version_root)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


def status():
    pins = load_pins()
    sel = pins["selected"]
    archive = os.path.join(pins["policy"]["downloads_dir"], sel["asset_name"])
    root = prefix_dir(pins)
    print("toolchain     :", sel["id"])
    print("postgres      :", sel["postgres_version"],
          "| source", sel["build"]["source_tag"], "@", sel["build"]["source_commit"][:12])
    print("archive       :", archive, "(present)" if os.path.isfile(archive) else "(missing)")
    print("tool tree     :", root)
    if os.path.isdir(root):
        try:
            verify_tree(pins)
            print("pinned tree   : OK")
        except RuntimeError as exc:
            print("pinned tree   : NOT READY -", exc)
    else:
        print("pinned tree   : not extracted")
    print("postgres exec : never started by this script")


def verify():
    pins = load_pins()
    sel = pins["selected"]
    archive = os.path.join(pins["policy"]["downloads_dir"], sel["asset_name"])
    if not os.path.isfile(archive):
        print("FAIL: archive missing at", archive)
        return 1
    size = os.path.getsize(archive)
    digest = sha256_file(archive)
    ok = size == sel["asset_size"] and digest == sel["asset_sha256"]
    print("archive size  :", size, "(expected", sel["asset_size"], ")")
    print("archive sha256:", digest)
    print("archive pin   :", "PASS" if ok else "FAIL")
    if not ok:
        return 1
    verify_tree(pins)
    print("tree pin      : PASS (", len(sel["core_sha256"]), "files )")
    return 0


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("status", "--status"):
        status()
        return 0
    if argv and argv[0] in ("verify", "--verify"):
        return verify()

    download_flag = any(item in ("-Download", "--download") for item in argv)
    pins = load_pins()
    sel = pins["selected"]
    target = os.path.join(pins["policy"]["downloads_dir"], sel["asset_name"])

    if download_flag:
        download(pins)
    else:
        if not os.path.isfile(target):
            raise RuntimeError(f"archive missing at {target}; re-run with -Download")
        if sha256_file(target) != sel["asset_sha256"]:
            raise RuntimeError("archive hash mismatch; re-run with -Download")

    extract(pins)
    verify_tree(pins)
    print("prepare: PASS (", len(sel["core_sha256"]), "pinned files verified )")
    print("no PostgreSQL process was started")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except RuntimeError as exc:
        print("ERROR:", exc, file=sys.stderr)
        raise SystemExit(1)
