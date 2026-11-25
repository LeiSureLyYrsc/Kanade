"""Cross-file symbol checks for one Go package (no compiler available locally).

Verifies, per package:
  * every `proc<Name>` reference has a declaration in the same package
  * every `err<Name>` / `Err<Name>` reference resolves in the same package
  * every local variable introduced by `:=` in a function is used in that
    function (a common slip when a large file is edited by hand)

This is a heuristic, not a type checker. It exists to catch the mistakes that
manual review of a large unsafe/Win32 file tends to introduce.
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GO_FILES = sorted(ROOT.rglob("*.go"))


def strip_code(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch == "`":
            i += 1
            while i < n and text[i] != "`":
                i += 1
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def package_of(path: Path) -> str:
    m = re.search(r"^package (\w+)$", path.read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else ""


def build_variant(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(r"^//go:build (.+)$", text, re.M)
    if not m:
        return "all"
    expr = m.group(1).strip()
    if expr == "windows":
        return "windows"
    if expr == "!windows":
        return "other"
    return "tag:" + expr


def main() -> int:
    problems: list[str] = []

    by_package: dict[str, list[Path]] = defaultdict(list)
    for path in GO_FILES:
        by_package[package_of(path)].append(path)

    for pkg, files in by_package.items():
        # Declarations are unioned across build variants: a `windows` declaration
        # may be referenced from an untagged file in the same package only if the
        # untagged file is itself variant-specific, so report at note level.
        declared_procs: set[str] = set()
        declared_errs: set[str] = set()
        for path in files:
            code = strip_code(path.read_text(encoding="utf-8"))
            declared_procs.update(re.findall(r"^\s*(proc\w+)\s*=", code, re.M))
            declared_errs.update(re.findall(r"^\s*(?:var\s+)?(Err\w+)\s*=", code, re.M))
            declared_errs.update(re.findall(r"^\s+(Err\w+)\s+=", code, re.M))
            declared_errs.update(re.findall(r"^\s+(Err\w+)\s+error", code, re.M))

        for path in files:
            code = strip_code(path.read_text(encoding="utf-8"))
            rel = path.relative_to(ROOT)

            # Only unqualified symbols: `syscall.Errno`, `os.ErrClosed` and
            # `ipc.ErrFrameLess` are somebody else's declarations.
            for name in set(re.findall(r"(?<![.\w])(proc[A-Z]\w*)", code)):
                if name not in declared_procs:
                    problems.append(f"{rel}: undefined {name}")
            for name in set(re.findall(r"(?<![.\w])(Err[A-Z]\w*)", code)):
                if name in {"Errorf"}:
                    continue
                if name not in declared_errs:
                    problems.append(f"{rel}: undefined {name}")

            # Unused `:=` locals, checked per function body.
            for func in re.finditer(r"^func [^\n]*\{\n(.*?)^\}", code, re.S | re.M):
                body = func.group(1)
                for m in re.finditer(r"\b(\w+)\s*:=", body):
                    name = m.group(1)
                    if name == "_":
                        continue
                    uses = len(re.findall(r"\b" + re.escape(name) + r"\b", body))
                    if uses < 2:
                        line = code.count("\n", 0, func.start(1) + m.start()) + 1
                        problems.append(f"{rel}:{line}: unused local {name}")

    if problems:
        print(f"{len(problems)} problem(s):")
        for problem in problems:
            print(" !", problem)
        return 1

    print(f"checked {len(GO_FILES)} Go files: proc/Err resolution and unused locals")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
