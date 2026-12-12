#!/usr/bin/env python3
"""finalwisp v2 CI guardrail linter (v2 architecture spec sections 2.1, 4, 5, 7).

Enforces:
1. Hard production code line cap <= 16,350 (non-blank, non-comment lines outside `#[cfg(test)]`, raised from 9,500 -> 11,500 -> 13,500 -> 14,000 -> 15,800 -> 16,000 -> 16,050 -> 16,120 -> 16,200 -> 16,350 per recorded decisions in v2 release records).
2. `#[cfg(...)]` / `#![cfg(...)]` / `#[cfg_attr(...)]` (other than `#[cfg(test)]`) confined strictly to:
   - `io/mod.rs`, `io/sock.rs`, `tls.rs`, `main.rs`
3. Zero `libc` references (including `use libc` / `extern crate libc`) and zero `dyn` trait objects
   inside `core/` and `proto/` (outside `#[cfg(test)]`), scanned across lines via Rust tokenization.
4. Once `core/stream.rs` or `core/conn.rs` exist, compiler-evaluated production `const` size asserts
   (`const _: () = assert!(...size_of::<Stream>() <= 192)` / `<= 256`) must be present outside tests.
5. `--self-test` verifies that planted violations fail red.
"""

from __future__ import annotations

import argparse
import re
import sys
import tempfile
from pathlib import Path

PROD_LOC_CAP = 16350
CFG_ALLOWED_FILES = {
    "io/mod.rs",
    "io/sock.rs",
    "tls.rs",
    "main.rs",
}
TEST_ONLY_FILES = {
    "io/test_engine.rs",
}


def strip_comments_and_strings(src: str) -> list[str]:
    """Strip Rust line/block comments and string/raw-string/char contents while preserving newlines.

    String and raw-string literals are replaced by `""` on their start line (and spaces on
    continuation lines) so quotes inside raw strings never confuse subsequent code scanning.
    """
    out: list[str] = []
    i = 0
    n = len(src)
    in_block_comment = 0
    cur: list[str] = []

    def is_ident_char(c: str) -> bool:
        return c.isalnum() or c == "_"

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

        if in_block_comment > 0:
            if ch == "/" and nxt == "*":
                in_block_comment += 1
                i += 2
            elif ch == "*" and nxt == "/":
                in_block_comment -= 1
                i += 2
            elif ch == "\n":
                out.append("".join(cur))
                cur = []
                i += 1
            else:
                i += 1
            continue

        # Line comment
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue

        # Nested block comment
        if ch == "/" and nxt == "*":
            in_block_comment += 1
            i += 2
            continue

        # Raw strings: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        prev = src[i - 1] if i > 0 else ""
        if not is_ident_char(prev):
            raw_start = -1
            if ch == "r":
                raw_start = i + 1
            elif ch in ("b", "c") and nxt == "r":
                raw_start = i + 2
            if raw_start != -1:
                j = raw_start
                while j < n and src[j] == "#":
                    j += 1
                hashes = j - raw_start
                if j < n and src[j] == '"':
                    cur.append('""')
                    j += 1
                    end_marker = '"' + ("#" * hashes)
                    while j < n:
                        if src.startswith(end_marker, j):
                            j += len(end_marker)
                            break
                        if src[j] == "\n":
                            out.append("".join(cur))
                            cur = []
                        j += 1
                    i = j
                    continue

        # Normal or byte/c string literal
        if ch == '"':
            cur.append('""')
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    if src[i + 1] == "\n":
                        out.append("".join(cur))
                        cur = []
                    i += 2
                    continue
                if src[i] == '"':
                    i += 1
                    break
                if src[i] == "\n":
                    out.append("".join(cur))
                    cur = []
                i += 1
            continue

        # Char literal (distinguished from lifetime `'a`)
        if ch == "'" and nxt != "" and (nxt == "\\" or (i + 2 < n and src[i + 2] == "'")):
            cur.append("''")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if src[i] == "'":
                    i += 1
                    break
                if src[i] == "\n":
                    out.append("".join(cur))
                    cur = []
                    i += 1
                    break
                i += 1
            continue

        if ch == "\n":
            out.append("".join(cur))
            cur = []
            i += 1
            continue

        cur.append(ch)
        i += 1

    out.append("".join(cur))
    return out


def extract_prod_source(src: str) -> tuple[list[tuple[int, str]], str]:
    """Return `(prod_lines, prod_text_with_newlines)` with `#[cfg(test)]` items excluded."""
    cleaned = strip_comments_and_strings(src)
    prod: list[tuple[int, str]] = []
    prod_full_lines: list[str] = []

    pending_cfg_test = False
    skip_brace_depth = 0
    in_skip_block = False

    # Collapse multiline `#[cfg(\n test \n)]` detection cleanly by tracking bracket depth on `#[`
    i = 0
    total = len(cleaned)
    while i < total:
        line = cleaned[i]
        lineno = i + 1
        s = line.strip()

        if in_skip_block:
            skip_brace_depth += line.count("{") - line.count("}")
            if skip_brace_depth <= 0:
                in_skip_block = False
                skip_brace_depth = 0
            prod_full_lines.append("")
            i += 1
            continue

        if pending_cfg_test:
            prod_full_lines.append("")
            if not s or s.startswith("#["):
                i += 1
                continue
            opens = line.count("{")
            closes = line.count("}")
            if opens > 0:
                skip_brace_depth = opens - closes
                if skip_brace_depth > 0:
                    in_skip_block = True
                pending_cfg_test = False
            elif s.endswith(";"):
                pending_cfg_test = False
            i += 1
            continue

        if re.match(r"^#\[\s*cfg\s*\(\s*test\s*\)\s*\]", s):
            rest = re.sub(r"^#\[\s*cfg\s*\(\s*test\s*\)\s*\]", "", s).strip()
            prod_full_lines.append("")
            if rest:
                opens = rest.count("{")
                closes = rest.count("}")
                if opens > 0:
                    if opens - closes > 0:
                        in_skip_block = True
                        skip_brace_depth = opens - closes
                elif not rest.endswith(";"):
                    pending_cfg_test = True
            else:
                pending_cfg_test = True
            i += 1
            continue

        if s:
            prod.append((lineno, s))
        prod_full_lines.append(line)
        i += 1

    return prod, "\n".join(prod_full_lines)


def lineno_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


# Cross-line token regexes run over comment/string-stripped production source.
CFG_ATTR_RE = re.compile(r"#!?\s*\[\s*(?:cfg|cfg_attr)\s*\(", re.DOTALL)
LIBC_TOKEN_RE = re.compile(r"\blibc\b")
DYN_TOKEN_RE = re.compile(r"\bdyn\s+[A-Za-z_:]", re.DOTALL)
STREAM_ASSERT_RE = re.compile(
    r"\bconst\s+_\s*:\s*\(\s*\)\s*=\s*assert!\s*\([^;]*size_of::<Stream>\(\)\s*<=\s*(\d+)",
    re.DOTALL,
)
CONN_ASSERT_RE = re.compile(
    r"\bconst\s+_\s*:\s*\(\s*\)\s*=\s*assert!\s*\([^;]*size_of::<Conn>\(\)\s*<=\s*(\d+)",
    re.DOTALL,
)


def check_tree(src_root: Path, loc_cap: int = PROD_LOC_CAP) -> tuple[int, list[str], dict[str, int]]:
    errors: list[str] = []
    per_file: dict[str, int] = {}
    total_loc = 0

    if not src_root.is_dir():
        return 0, [f"src directory not found: {src_root}"], per_file

    rs_files = sorted(src_root.rglob("*.rs"))
    for path in rs_files:
        rel = path.relative_to(src_root).as_posix()
        if rel in TEST_ONLY_FILES:
            continue
        text = path.read_text(encoding="utf-8")
        prod_lines, prod_text = extract_prod_source(text)
        per_file[rel] = len(prod_lines)
        total_loc += len(prod_lines)

        is_core_or_proto = rel.startswith("core/") or rel.startswith("proto/")
        cfg_allowed = rel in CFG_ALLOWED_FILES

        if not cfg_allowed:
            for m in CFG_ATTR_RE.finditer(prod_text):
                ln = lineno_of(prod_text, m.start())
                errors.append(
                    f"{rel}:{ln}: forbidden #[cfg]/#![cfg] outside allowed platform files ({sorted(CFG_ALLOWED_FILES)})"
                )

        if is_core_or_proto:
            for m in LIBC_TOKEN_RE.finditer(prod_text):
                ln = lineno_of(prod_text, m.start())
                errors.append(f"{rel}:{ln}: forbidden libc reference in core/ or proto/")
            for m in DYN_TOKEN_RE.finditer(prod_text):
                ln = lineno_of(prod_text, m.start())
                errors.append(f"{rel}:{ln}: forbidden `dyn` trait object in core/ or proto/")

        if rel == "core/stream.rs":
            m = STREAM_ASSERT_RE.search(prod_text)
            if not m:
                errors.append(
                    f"{rel}: missing production `const _: () = assert!(...size_of::<Stream>() <= ...)`"
                )
            elif int(m.group(1)) > 192:
                errors.append(f"{rel}: Stream size cap {m.group(1)} exceeds locked ceiling 192 B")

        if rel == "core/conn.rs":
            m = CONN_ASSERT_RE.search(prod_text)
            if not m:
                errors.append(
                    f"{rel}: missing production `const _: () = assert!(...size_of::<Conn>() <= ...)`"
                )
            elif int(m.group(1)) > 256:
                errors.append(f"{rel}: Conn size cap {m.group(1)} exceeds locked ceiling 256 B")

    if total_loc > loc_cap:
        errors.append(f"prod code lines {total_loc} exceeds hard CI cap {loc_cap}")

    return total_loc, errors, per_file


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="v2_lint_selftest_") as td:
        root = Path(td)
        (root / "core").mkdir()
        (root / "proto").mkdir()
        (root / "io").mkdir()

        # 1. Clean tree with raw string containing quotes passes and counts code lines after it.
        (root / "io" / "mod.rs").write_text(
            '#[cfg(target_os = "linux")]\npub mod epoll;\npub const S: &str = r#"quote " inside"#;\n'
        )
        (root / "core" / "worker.rs").write_text(
            'pub fn tick() {}\n#[cfg(test)]\nmod t {\n    #[cfg(target_os = "linux")]\n    fn x() { let _ = libc::read; }\n}\n'
        )
        loc, errs, _ = check_tree(root, loc_cap=50)
        assert not errs and loc == 4, f"clean case failed: loc={loc} errs={errs}"

        # 2. Raw string cannot hide subsequent production code lines from the LOC cap.
        (root / "core" / "raw.rs").write_text(
            'pub const X: &str = r#"hello " world"#;\n' + "pub const A: usize = 1;\n" * 60
        )
        _, errs, _ = check_tree(root, loc_cap=50)
        assert any("exceeds hard CI cap" in e for e in errs), f"raw string hid lines: {errs}"
        (root / "core" / "raw.rs").unlink()

        # 3. Planted multiline #[cfg] and inner #![cfg] in core/ fail.
        (root / "core" / "bad_cfg.rs").write_text('#![cfg(\n    target_os = "linux"\n)]\npub fn x() {}\n')
        _, errs, _ = check_tree(root, loc_cap=50)
        assert any("forbidden #[cfg]" in e for e in errs), f"missed inner/multiline cfg: {errs}"
        (root / "core" / "bad_cfg.rs").unlink()

        # 4. Planted aliased `use libc as sys;` in core/ fails.
        (root / "core" / "bad_sys.rs").write_text("use libc as sys;\npub fn x() { let _ = sys::EAGAIN; }\n")
        _, errs, _ = check_tree(root, loc_cap=50)
        assert any("forbidden libc" in e for e in errs), f"missed aliased libc: {errs}"
        (root / "core" / "bad_sys.rs").unlink()

        # 5. Planted multiline `dyn\nTrait` in proto/ fails.
        (root / "proto" / "bad_dyn.rs").write_text("pub fn x(_: &dyn\n    std::fmt::Debug) {}\n")
        _, errs, _ = check_tree(root, loc_cap=50)
        assert any("forbidden `dyn`" in e for e in errs), f"missed multiline dyn: {errs}"
        (root / "proto" / "bad_dyn.rs").unlink()

        # 6. Bare `size_of::<Stream>()` without `const _: () = assert!(... <= 192)` fails.
        (root / "core" / "stream.rs").write_text(
            "pub struct Stream { pub id: u32 }\npub fn sz() -> usize { std::mem::size_of::<Stream>() }\n"
        )
        _, errs, _ = check_tree(root, loc_cap=50)
        assert any("const _: () = assert!" in e for e in errs), f"missed weak size assert: {errs}"

        # 7. Oversized Stream cap (256 > 192) fails.
        (root / "core" / "stream.rs").write_text(
            "pub struct Stream { pub id: u32 }\nconst _: () = assert!(std::mem::size_of::<Stream>() <= 256);\n"
        )
        _, errs, _ = check_tree(root, loc_cap=50)
        assert any("exceeds locked ceiling 192" in e for e in errs), f"missed oversized cap: {errs}"

        # 8. Proper production const assert passes.
        (root / "core" / "stream.rs").write_text(
            "pub struct Stream { pub id: u32 }\nconst _: () = assert!(std::mem::size_of::<Stream>() <= 128);\n"
        )
        _, errs, _ = check_tree(root, loc_cap=50)
        assert not errs, f"valid stream assert failed: {errs}"

    print("v2_lint.py self-test: PASS (8/8 checks passed)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="finalwisp v2 CI guardrail linter")
    ap.add_argument(
        "--src",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "src",
        help="Path to server/src",
    )
    ap.add_argument("--cap", type=int, default=PROD_LOC_CAP)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    total_loc, errors, per_file = check_tree(args.src, loc_cap=args.cap)
    for rel, n in sorted(per_file.items()):
        print(f"  {n:5d}  {rel}")
    print(f"TOTAL prod code lines: {total_loc} / {args.cap}")

    if errors:
        print("\nLINT FAILURES:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print("v2_lint: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
