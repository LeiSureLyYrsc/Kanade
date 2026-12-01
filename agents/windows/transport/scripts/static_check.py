"""Static sanity checks for the Go sidecar lane.

This is NOT a compiler. It catches the mechanical errors that a review of 20+
new files is likely to miss when no Go toolchain is available locally (local
builds of this project are prohibited; compilation belongs to CI).

Failures (things Go would reject):
  * brace/paren/bracket imbalance outside strings, runes and comments
  * an import that is never referenced
  * the same package-level name declared twice in one package
  * NUL, U+FFFD or a UTF-8 BOM in a source file

Notes (not failures):
  * a package-level func/type that nothing references yet
  * a log/error line that mentions a secret-bearing field name
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GO_FILES = sorted(ROOT.rglob("*.go"))


def strip_code(text: str) -> str:
    """Remove comments, string literals and rune literals."""
    out = []
    i = 0
    n = len(text)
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
        if ch == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "'":
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def package_of(path: Path) -> str:
    text = path.read_text(encoding="utf-8")
    m = re.search(r"^package (\w+)$", text, re.M)
    return m.group(1) if m else ""


def build_variant(path: Path) -> str:
    """Return a coarse build-tag variant so complementary files are not compared.

    `//go:build windows` and `//go:build !windows` are mutually exclusive, so their
    declarations may legitimately repeat. Anything else is treated as shared.
    """
    text = path.read_text(encoding="utf-8")
    m = re.search(r"^//go:build (.+)$", text, re.M)
    if not m:
        return "all"
    expr = m.group(1).strip()
    if expr == "windows":
        return "windows"
    if expr == "!windows":
        return "other"
    m = re.search(r"^//go:build .*!(\w+)$", text, re.M)
    if m:
        return "without_" + m.group(1)
    m = re.search(r"^//go:build (\w+)$", text, re.M)
    if m:
        return "with_" + m.group(1)
    return "tagged:" + expr


def variants_compatible(a: str, b: str) -> bool:
    """Two variants can coexist in one build only if they are not complements."""
    if a == b or a == "all" or b == "all":
        return True
    pairs = {
        ("windows", "other"), ("other", "windows"),
        ("tagged:windows && kanade_transport", "tagged:!(windows && kanade_transport)"),
        ("tagged:!(windows && kanade_transport)", "tagged:windows && kanade_transport"),
    }
    if (a, b) in pairs:
        return False
    if a.startswith("without_") and b == "with_" + a[len("without_"):]:
        return False
    if b.startswith("without_") and a == "with_" + b[len("without_"):]:
        return False
    # Different positive tags are independent build configurations.
    return True


def check_balance(path: Path, failures: list[str]) -> None:
    code = strip_code(path.read_text(encoding="utf-8"))
    for opener, closer, label in (("{", "}", "brace"), ("(", ")", "paren"), ("[", "]", "bracket")):
        if code.count(opener) != code.count(closer):
            failures.append(
                f"{path.relative_to(ROOT)}: {label} imbalance "
                f"{code.count(opener)}/{code.count(closer)}"
            )


IMPORT_BLOCK = re.compile(r"^import \(\n(.*?)^\)\n", re.S | re.M)
SINGLE_IMPORT = re.compile(r'^import "([^"]+)"$', re.M)
QUOTED = re.compile(r'"([^"]+)"')


def check_imports(path: Path, failures: list[str]) -> None:
    text = path.read_text(encoding="utf-8")
    imports: list[str] = []
    for block in IMPORT_BLOCK.finditer(text):
        imports.extend(QUOTED.findall(block.group(1)))
    imports.extend(SINGLE_IMPORT.findall(text))
    if not imports:
        return
    code = strip_code(text)
    for imp in imports:
        parts = imp.split("/")
        name = parts[-1]
        if re.fullmatch(r"v\d+", name):
            name = parts[-2]
        alias = None
        for line in text.splitlines():
            m = re.match(r'^\s+(\w+)\s+"' + re.escape(imp) + r'"$', line)
            if m:
                alias = m.group(1)
        use = alias or name
        if not re.search(r"\b" + re.escape(use) + r"\.", code):
            failures.append(f"{path.relative_to(ROOT)}: import unused: {imp}")


# Package-level declarations: funcs, types, consts and vars at column 0 or in a
# single `const (` / `var (` block. A method is qualified by its receiver type so
# `Server.Close` and `Conn.Close` do not look like duplicates.
TOP_DECL = re.compile(r"^(?:func|type)\s+(?:\(\s*\w+\s+\*?(\w+)\s*\)\s*)?([A-Za-z_]\w*)", re.M)
BLOCK_DECL = re.compile(r"^(?:const|var)\s*\(\n(.*?)^\)", re.S | re.M)
BLOCK_NAME = re.compile(r"^\t([A-Za-z_]\w*)\s*(?:[A-Za-z_\[\]\.\*]+\s*)?=", re.M)
SINGLE_VAR = re.compile(r"^(?:const|var)\s+([A-Za-z_]\w*)\s*=", re.M)


def declared_names(path: Path) -> list[tuple[str, int]]:
    text = path.read_text(encoding="utf-8")
    code = strip_code(text)
    found: list[tuple[str, int]] = []
    for m in TOP_DECL.finditer(code):
        receiver, name = m.group(1), m.group(2)
        key = f"{receiver}.{name}" if receiver else name
        line = code.count("\n", 0, m.start()) + 1
        found.append((key, line))
    for block in BLOCK_DECL.finditer(code):
        base = code.count("\n", 0, block.start(1))
        for name in BLOCK_NAME.finditer(block.group(1)):
            line = base + block.group(1).count("\n", 0, name.start()) + 1
            found.append((name.group(1), line))
    for m in SINGLE_VAR.finditer(code):
        line = code.count("\n", 0, m.start()) + 1
        found.append((m.group(1), line))
    return found


def check_duplicates(by_package: dict[str, list[Path]], failures: list[str]) -> None:
    for pkg, files in by_package.items():
        # Only compare declarations that can coexist in the same build variant.
        declared: list[tuple[str, str, str]] = []  # (variant, name, file)
        for path in files:
            variant = build_variant(path)
            rel = str(path.relative_to(ROOT))
            for name, _line in declared_names(path):
                declared.append((variant, name, rel))
        for i, (variant_a, name_a, file_a) in enumerate(declared):
            for variant_b, name_b, file_b in declared[i + 1:]:
                if name_a != name_b or file_a == file_b:
                    continue
                if not variants_compatible(variant_a, variant_b):
                    continue
                failures.append(
                    f"package {pkg}: duplicate declaration {name_a} "
                    f"in {file_a} and {file_b}"
                )


def check_bytes(path: Path, failures: list[str]) -> None:
    raw = path.read_bytes()
    if b"\x00" in raw:
        failures.append(f"{path.relative_to(ROOT)}: contains NUL")
    text = raw.decode("utf-8", errors="replace")
    if "\ufffd" in text:
        failures.append(f"{path.relative_to(ROOT)}: contains U+FFFD (mangled encoding)")
    if raw.startswith(b"\xef\xbb\xbf"):
        failures.append(f"{path.relative_to(ROOT)}: has a UTF-8 BOM")


SECRETISH = re.compile(
    r"(?:log|Log|Error\(\)|stderr|Fprint|Println|Printf)[^\n]{0,120}"
    r"(?:local_seed|peer_key|exporter|LocalSeed|PeerKey|Exporter)",
)


def collect_notes(path: Path, package_code: str, notes: list[str]) -> None:
    text = path.read_text(encoding="utf-8")
    for name, line in declared_names(path):
        if "." in name:
            # A method: call sites are `recv.method(...)`, and an interface
            # implementation is legitimately "unreferenced" by name.
            continue
        if name[0].isupper() or name in {"main", "init"}:
            continue
        if not re.search(r"\b" + re.escape(name) + r"\b", package_code):
            notes.append(f"{path.relative_to(ROOT)}:{line}: unreferenced: {name}")

    for lineno, line in enumerate(text.splitlines(), 1):
        if SECRETISH.search(line) and "never" not in line.lower():
            notes.append(
                f"{path.relative_to(ROOT)}:{lineno}: check secret in log/error path"
            )


def main() -> int:
    failures: list[str] = []
    notes: list[str] = []
    if not GO_FILES:
        print("no Go files found", file=sys.stderr)
        return 1

    by_package: dict[str, list[Path]] = {}
    for path in GO_FILES:
        key = f"{path.parent.relative_to(ROOT)} ({package_of(path)})"
        by_package.setdefault(key, []).append(path)

    for path in GO_FILES:
        check_bytes(path, failures)
        check_balance(path, failures)
        check_imports(path, failures)

    check_duplicates(by_package, failures)

    for pkg, files in by_package.items():
        package_code = "".join(strip_code(p.read_text(encoding="utf-8")) for p in files)
        for path in files:
            collect_notes(path, package_code, notes)

    if notes:
        print(f"{len(notes)} note(s):")
        for note in notes:
            print(" .", note)

    if failures:
        print(f"{len(failures)} failure(s):")
        for failure in failures:
            print(" !", failure)
        return 1

    print(
        f"checked {len(GO_FILES)} Go files in {len(by_package)} packages: "
        "balance, imports, duplicate declarations, encoding"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
