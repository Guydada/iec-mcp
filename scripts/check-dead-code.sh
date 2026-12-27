#!/usr/bin/env bash
# aos-gate-sha: a2018e6d218a
# SPDX-License-Identifier: MIT
# Canonical Agent-OS dead-code, orphan-file, unused-dep & suppression hygiene gate.
# Standalone (zero external dependencies beyond Python 3 stdlib); supports optional
# .agents/contract.toml `[dead_code]` with precedence: CLI > env > contract > defaults.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: check-dead-code.sh [--root <dir>] [--json] [--self-test] [-h|--help]

Catch high-signal dead code across polyglot repositories with zero external
dependencies (Python 3 stdlib only):
  - Broken tracked/unignored symlinks
  - Dead intermediate artifacts (*_raw.png, *.bak, *.orig, *.old)
  - Python AST: unused imports (F401), unused locals (F841), dead private defs
  - Rust: blanket #![allow(dead_code|unused)], unjustified #[allow(dead_code|unused*)],
          orphan src/*.rs files, unused direct Cargo.toml [dependencies]
  - TypeScript/JS: tsconfig noUnusedLocals/noUnusedParameters, orphan src/ files
  - Test-only zombie source files (.ts/.tsx/.py/.swift only referenced by tests)
  - Swift/Apple: project.yml app target linked frameworks with 0 imports
  - Unreferenced scripts in scripts/ or tools/

Flags:
  --root <dir>  Target repository root (defaults to REPO_ROOT, git root, or cwd)
  --json        Emit structured JSON report ({ok, enabled, mode, errors, warnings, counts})
  --self-test   Run synthetic positive & negative controls in an isolated temp dir
  -h, --help    Show this help message

Environment variables (override .agents/contract.toml):
  REPO_ROOT=""                         Target repository root (overridden by --root)
  REPO_MODE="standalone"               "standalone" (full repo) or "fork" (delta vs UPSTREAM_REF)
  UPSTREAM_REF="upstream/main"         Git ref used as merge-base when REPO_MODE=fork
  DEAD_CODE_ENABLED=""                 "1" to enforce, "0" for advisory mode
  DEAD_CODE_ALLOW_PATHS=""             Space-separated paths/globs to skip
  DEAD_CODE_ALLOW_UNUSED_DEPS=""       Space-separated crate/framework names to allow
  DEAD_CODE_ALLOW_TEST_ONLY=""         Space-separated paths/globs allowed test-only
  DEAD_CODE_REQUIRE_TS_UNUSED_FLAGS="" "1" or "0"
  DEAD_CODE_CHECK_SCRIPTS=""           "1" or "0"
EOF
}

CLI_ROOT=""
JSON_MODE=0
SELF_TEST=0
while [ $# -gt 0 ]; do
    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        --json)
            JSON_MODE=1
            shift
            ;;
        --self-test)
            SELF_TEST=1
            shift
            ;;
        --root)
            [ $# -ge 2 ] || { echo "check-dead-code: error: --root requires a directory argument" >&2; exit 2; }
            CLI_ROOT="$2"
            shift 2
            ;;
        *)
            echo "check-dead-code: error: unknown argument '$1' (try --help)" >&2
            exit 2
            ;;
    esac
done

TARGET_ROOT=""
if [ "$SELF_TEST" -eq 0 ]; then
    TARGET_ROOT="${CLI_ROOT:-${REPO_ROOT:-}}"
    if [ -z "$TARGET_ROOT" ]; then
        TARGET_ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
    fi
    if [ ! -d "$TARGET_ROOT" ]; then
        echo "check-dead-code: error: root directory does not exist: $TARGET_ROOT" >&2
        exit 2
    fi
fi

TARGET_ROOT="$TARGET_ROOT" JSON_MODE="$JSON_MODE" SELF_TEST="$SELF_TEST" SCRIPT_PATH="$0" python3 - <<'PY'
from __future__ import annotations

import ast
import fnmatch
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

JSON_MODE = os.environ["JSON_MODE"] == "1"
SELF_TEST = os.environ["SELF_TEST"] == "1"
SCRIPT_PATH = os.environ["SCRIPT_PATH"]

SKIP_PARTS = frozenset({
    ".git",
    "third_party",
    "third-party",
    "vendor",
    "node_modules",
    ".venv",
    "venv",
    "target",
    ".build",
    ".swiftpm",
    "dist",
    "out",
    "build",
    ".next",
    ".astro",
    ".wrangler",
    "__pycache__",
    "DerivedData",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
})

DEAD_ARTIFACT_RE = re.compile(r"(?:_raw\.png|\.(?:bak|orig|old))$", re.IGNORECASE)
NOQA_RE = re.compile(r"#\s*noqa\b(?:\s*:\s*([A-Za-z0-9_,\s]+))?", re.IGNORECASE)
WHY_COMMENT_RE = re.compile(r"(?://|/\*)\s*(?:WHY|INVARIANT)\s*:")
RUST_BLANKET_ALLOW_RE = re.compile(
    r"#!\s*\[\s*(?:cfg_attr\([^)]*,\s*)?allow\s*\(([^)]*)\)\s*\]"
)
RUST_ITEM_ALLOW_RE = re.compile(
    r"(?<!#)#\s*\[\s*(?:cfg_attr\([^)]*,\s*)?allow\s*\(([^)]*)\)\s*\]"
)
RUST_BLANKET_LINTS_RE = re.compile(
    r"\b(?:dead_code|unused|unused_imports|unused_variables|unused_mut|unused_assignments|unused_macros)\b"
)
RUST_ITEM_LINTS_RE = re.compile(r"\b(?:dead_code|unused(?:_[a-z_]+)?)\b")
RUST_CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*(?:test|all\s*\(\s*test\b[^)]*\))\s*\)\s*\]")
RUST_MOD_DECL_RE = re.compile(r"\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
RUST_PATH_ATTR_RE = re.compile(r'#\s*\[\s*path\s*=\s*"([^"]+)"\s*\]')
RUST_INCLUDE_RE = re.compile(r'\binclude(?:_str|_bytes)?!\s*\(\s*(?:concat!\s*\([^)]*"([^"]+)"[^)]*\)|"([^"]+)")')

TS_JS_EXTS = (".ts", ".tsx", ".js", ".mjs")
TS_JS_ALL_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
TS_ENTRY_NAMES = frozenset({
    "main", "index", "app", "cli", "worker", "server", "client",
    "middleware", "instrumentation", "content.config", "env.d", "vite-env.d",
})
TS_ENTRY_DIRS = frozenset({
    "pages", "layouts", "routes", "api", "content", "migrations",
    "tests", "test", "__tests__", "fixtures", "stories", "__mocks__",
})
STANDARD_GATE_SCRIPTS = frozenset({
    "check-invariants.py",
    "verify.sh",
    "install-git-hooks.sh",
    "pre-push.sh",
    "secret-scan.sh",
    "pii-scan.py",
})
PY_ENTRY_NAMES = frozenset({
    "__init__.py", "__main__.py", "main.py", "cli.py", "app.py",
    "wsgi.py", "asgi.py", "manage.py", "conftest.py", "setup.py",
})
SWIFT_TYPE_DECL_RE = re.compile(
    r"^\s*(?:(?:public|internal|open|package|private|fileprivate|final|nonisolated|indirect|@\w+(?:\([^)]*\))?)\s+)*"
    r"(?:struct|class|enum|actor|protocol)\s+([A-Za-z_][A-Za-z0-9_]*)\b",
    re.MULTILINE,
)
SWIFT_RUNTIME_ENTRY_RE = re.compile(
    r"@main\b|@UIApplicationMain\b|@NSApplicationMain\b|:\s*[^{\n]*\b(?:App|Widget|WidgetBundle|ControlWidget|AppIntent|LiveActivity|ActivityAttributes|PreviewProvider)\b|#Preview\b"
)


def _path_skipped(rel: str) -> bool:
    parts = pathlib.PurePosixPath(rel).parts
    return any(part in SKIP_PARTS for part in parts)


def _matches_allow(rel: str, patterns: list[str]) -> bool:
    norm = rel.replace("\\", "/")
    name = pathlib.PurePosixPath(norm).name
    for raw in patterns:
        pat = raw.strip().replace("\\", "/")
        if not pat:
            continue
        if norm == pat or name == pat:
            return True
        if pat.endswith("/") and norm.startswith(pat):
            return True
        if norm.startswith(pat + "/"):
            return True
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(name, pat):
            return True
    return False


def load_contract(root: pathlib.Path) -> dict[str, Any]:
    contract_path = root / ".agents" / "contract.toml"
    has_contract = contract_path.is_file()
    cfg: dict[str, Any] = {
        "repo_mode": "standalone",
        "upstream_ref": "upstream/main",
        # INVARIANT: Legacy repos with .agents/contract.toml lacking [dead_code] default to
        # advisory mode (enabled=False); standalone directories without a contract enforce directly.
        "enabled": not has_contract,
        "allow_paths": [],
        "allow_unused_deps": [],
        "allow_test_only": [],
        "require_ts_unused_flags": True,
        "check_scripts": True,
    }
    if has_contract and tomllib is not None:
        try:
            data = tomllib.loads(contract_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f".agents/contract.toml parse error: {exc}") from exc
        repo_sec = data.get("repo", {})
        if isinstance(repo_sec, dict):
            if "mode" in repo_sec:
                cfg["repo_mode"] = str(repo_sec["mode"])
            if "upstream_ref" in repo_sec:
                cfg["upstream_ref"] = str(repo_sec["upstream_ref"])
        dc = data.get("dead_code", {})
        if isinstance(dc, dict):
            if "enabled" in dc:
                cfg["enabled"] = bool(dc["enabled"])
            for lkey in ("allow_paths", "allow_unused_deps", "allow_test_only"):
                if isinstance(dc.get(lkey), list):
                    cfg[lkey] = [str(x) for x in dc[lkey] if isinstance(x, str)]
            if "require_ts_unused_flags" in dc:
                cfg["require_ts_unused_flags"] = bool(dc["require_ts_unused_flags"])
            if "check_scripts" in dc:
                cfg["check_scripts"] = bool(dc["check_scripts"])

    if os.environ.get("REPO_MODE"):
        cfg["repo_mode"] = os.environ["REPO_MODE"]
    if os.environ.get("UPSTREAM_REF"):
        cfg["upstream_ref"] = os.environ["UPSTREAM_REF"]
    if os.environ.get("DEAD_CODE_ENABLED") not in (None, ""):
        cfg["enabled"] = os.environ["DEAD_CODE_ENABLED"] == "1"
    if os.environ.get("DEAD_CODE_REQUIRE_TS_UNUSED_FLAGS") not in (None, ""):
        cfg["require_ts_unused_flags"] = os.environ["DEAD_CODE_REQUIRE_TS_UNUSED_FLAGS"] == "1"
    if os.environ.get("DEAD_CODE_CHECK_SCRIPTS") not in (None, ""):
        cfg["check_scripts"] = os.environ["DEAD_CODE_CHECK_SCRIPTS"] == "1"
    for env_k, cfg_k in (
        ("DEAD_CODE_ALLOW_PATHS", "allow_paths"),
        ("DEAD_CODE_ALLOW_UNUSED_DEPS", "allow_unused_deps"),
        ("DEAD_CODE_ALLOW_TEST_ONLY", "allow_test_only"),
    ):
        if os.environ.get(env_k):
            cfg[cfg_k] = [x for x in os.environ[env_k].split() if x]
    return cfg


def discover_files(root: pathlib.Path) -> tuple[list[str], bool]:
    in_git = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
        check=False,
    ).returncode == 0
    if in_git:
        res = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-coz", "--exclude-standard"],
            capture_output=True,
            check=False,
        )
        if res.returncode == 0:
            files = sorted(
                p.decode("utf-8", errors="replace")
                for p in res.stdout.split(b"\x00")
                if p
            )
            return files, True
    out: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = pathlib.Path(dirpath)
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            cand = dp / d
            if cand.is_symlink():
                out.append(cand.relative_to(root).as_posix())
            elif d not in SKIP_PARTS:
                kept_dirs.append(d)
        dirnames[:] = kept_dirs
        for fn in sorted(filenames):
            out.append((dp / fn).relative_to(root).as_posix())
    return sorted(out), False


def fork_delta_paths(root: pathlib.Path, upstream_ref: str) -> set[str]:
    mb = subprocess.run(
        ["git", "-C", str(root), "merge-base", upstream_ref, "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if mb.returncode != 0 or not mb.stdout.strip():
        raise ValueError(
            f"mode='fork' cannot resolve merge-base with {upstream_ref!r} -> "
            "run `git fetch upstream` or update `[repo].upstream_ref` in .agents/contract.toml"
        )
    base = mb.stdout.strip()
    changed: set[str] = set()
    for cmd in (
        ["git", "-C", str(root), "diff", "--name-only", "-z", base],
        ["git", "-C", str(root), "diff", "--name-only", "--cached", "-z", base],
        ["git", "-C", str(root), "ls-files", "-z", "-o", "--exclude-standard"],
    ):
        res = subprocess.run(cmd, capture_output=True, check=False)
        if res.returncode == 0:
            for raw in res.stdout.split(b"\x00"):
                if raw:
                    changed.add(raw.decode("utf-8", errors="replace"))
    return changed


def strip_c_like_comments(src: str, *, nested_block: bool = False) -> str:
    """Strip // and /* ... */ comments outside string literals, preserving line numbers."""
    out: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            end = n if nl < 0 else nl
            out.append(" " * (end - i))
            i = end
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if nested_block and j + 1 < n and src[j] == "/" and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif j + 1 < n and src[j] == "*" and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append("".join("\n" if c == "\n" else " " for c in src[i:j]))
            i = j
            continue
        if nested_block:
            # Rust raw strings r#"..."#, br#"..."#, cr#"..."#
            raw_start = None
            if ch == "r":
                raw_start = i + 1
            elif ch in ("b", "c") and i + 1 < n and src[i + 1] == "r":
                raw_start = i + 2
            if raw_start is not None:
                j = raw_start
                while j < n and src[j] == "#":
                    j += 1
                if j < n and src[j] == '"':
                    closing = '"' + ("#" * (j - raw_start))
                    end = src.find(closing, j + 1)
                    end_pos = n if end < 0 else end + len(closing)
                    out.append(src[i:end_pos])
                    i = end_pos
                    continue
        if ch in ('"', "'", "`"):
            # Skip single-quote char/lifetime tokens in Rust when nested_block is True
            if nested_block and ch == "'":
                out.append(ch)
                i += 1
                continue
            quote = ch
            j = i + 1
            while j < n:
                if src[j] == "\\":
                    j += 2
                    continue
                if src[j] == quote:
                    j += 1
                    break
                if quote != "`" and src[j] == "\n":
                    break
                j += 1
            out.append(src[i:j])
            i = j
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def parse_jsonc(text: str) -> Any:
    cleaned = strip_c_like_comments(text, nested_block=False)
    # Remove trailing commas before } or ] outside strings
    out: list[str] = []
    n = len(cleaned)
    i = 0
    in_str = False
    while i < n:
        ch = cleaned[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                out.append(cleaned[i])
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == ",":
            j = i + 1
            while j < n and cleaned[j] in " \t\r\n":
                j += 1
            if j < n and cleaned[j] in "}]":
                i += 1
                continue
        out.append(ch)
        i += 1
    return json.loads("".join(out))


# --- 1. Broken symlinks & 2. Dead intermediate artifacts ---

def check_symlinks_and_artifacts(
    root: pathlib.Path,
    candidates: list[str],
    allow_paths: list[str],
) -> tuple[list[str], list[str]]:
    sym_errs: list[str] = []
    art_errs: list[str] = []
    for rel in candidates:
        if _path_skipped(rel) or _matches_allow(rel, allow_paths):
            continue
        p = root / rel
        if p.is_symlink():
            if not p.exists():
                try:
                    target = os.readlink(p)
                except OSError:
                    target = "<unreadable>"
                sym_errs.append(
                    f"{rel}: broken tracked symlink (-> {target}) -> remove dead symlink or repair target"
                )
            continue
        if p.is_file() and DEAD_ARTIFACT_RE.search(p.name):
            art_errs.append(
                f"{rel}: dead intermediate artifact -> delete file or allowlist in [dead_code].allow_paths"
            )
    return sym_errs, art_errs


# --- 3. Python AST checks (F401, F841, dead private defs) ---

def _line_has_noqa(lines: list[str], lineno: int, code: str) -> bool:
    if lineno < 1 or lineno > len(lines):
        return False
    m = NOQA_RE.search(lines[lineno - 1])
    if not m:
        return False
    codes_raw = m.group(1)
    if not codes_raw:
        return True
    codes = {tok.strip().upper() for tok in codes_raw.split(",") if tok.strip()}
    return code.upper() in codes


def _extract_string_expr_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            val = sub.value.strip()
            if not val or len(val) > 300:
                continue
            try:
                expr = ast.parse(val, mode="eval")
            except SyntaxError:
                continue
            for n in ast.walk(expr):
                if isinstance(n, ast.Name):
                    names.add(n.id)
    return names


def _collect_annotation_string_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.returns is not None:
                names |= _extract_string_expr_names(node.returns)
            for arg in (
                *node.args.posonlyargs,
                *node.args.args,
                *node.args.kwonlyargs,
                *([] if node.args.vararg is None else [node.args.vararg]),
                *([] if node.args.kwarg is None else [node.args.kwarg]),
            ):
                if arg.annotation is not None:
                    names |= _extract_string_expr_names(arg.annotation)
        elif isinstance(node, ast.AnnAssign) and node.annotation is not None:
            names |= _extract_string_expr_names(node.annotation)
        elif isinstance(node, ast.Call):
            fn = node.func
            fn_name = fn.id if isinstance(fn, ast.Name) else (fn.attr if isinstance(fn, ast.Attribute) else "")
            if fn_name in ("cast", "NewType", "TypeVar", "ParamSpec") and node.args:
                names |= _extract_string_expr_names(node.args[0])
                for kw in node.keywords:
                    if kw.arg in ("bound", "default") and kw.value is not None:
                        names |= _extract_string_expr_names(kw.value)
    return names


def _extract_dunder_all(tree: ast.Module) -> set[str]:
    exported: set[str] = set()
    for stmt in tree.body:
        target_is_all = False
        val: ast.AST | None = None
        if isinstance(stmt, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets):
                target_is_all = True
                val = stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == "__all__":
                target_is_all = True
                val = stmt.value
        elif isinstance(stmt, ast.AugAssign):
            if isinstance(stmt.target, ast.Name) and stmt.target.id == "__all__":
                target_is_all = True
                val = stmt.value
        if target_is_all and isinstance(val, (ast.List, ast.Tuple, ast.Set)):
            for elt in val.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    exported.add(elt.value)
    return exported


def _collect_direct_body_stores(func: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[list[tuple[str, int]], set[str], bool]:
    """Return ([(name, lineno)], global_or_nonlocal_names, uses_locals_introspection) for direct body."""
    stores: list[tuple[str, int]] = []
    outer_decls: set[str] = set()
    uses_locals = False

    def collect_target(target: ast.AST, lineno: int) -> None:
        if isinstance(target, ast.Name) and isinstance(target.ctx, ast.Store):
            stores.append((target.id, getattr(target, "lineno", lineno)))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                collect_target(elt, lineno)
        elif isinstance(target, ast.Starred):
            collect_target(target.value, lineno)

    def walk_expr(expr: ast.AST) -> None:
        nonlocal uses_locals
        if isinstance(expr, (ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            return
        if isinstance(expr, ast.NamedExpr) and isinstance(expr.target, ast.Name):
            stores.append((expr.target.id, getattr(expr.target, "lineno", expr.lineno)))
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
            if expr.func.id in ("locals", "vars") and not expr.args:
                uses_locals = True
        for child in ast.iter_child_nodes(expr):
            walk_expr(child)

    def walk_stmts(stmts: list[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                # Still inspect decorators & defaults which execute in enclosing scope
                for dec in stmt.decorator_list:
                    walk_expr(dec)
                continue
            if isinstance(stmt, (ast.Global, ast.Nonlocal)):
                outer_decls.update(stmt.names)
                continue
            if isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    collect_target(t, stmt.lineno)
                walk_expr(stmt.value)
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    collect_target(stmt.target, stmt.lineno)
                    walk_expr(stmt.value)
            elif isinstance(stmt, ast.If):
                walk_expr(stmt.test)
                walk_stmts(stmt.body)
                walk_stmts(stmt.orelse)
            elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                walk_expr(stmt.iter)
                walk_stmts(stmt.body)
                walk_stmts(stmt.orelse)
            elif isinstance(stmt, ast.While):
                walk_expr(stmt.test)
                walk_stmts(stmt.body)
                walk_stmts(stmt.orelse)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    walk_expr(item.context_expr)
                walk_stmts(stmt.body)
            elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
                walk_stmts(stmt.body)
                for h in stmt.handlers:
                    walk_stmts(h.body)
                walk_stmts(stmt.orelse)
                walk_stmts(stmt.finalbody)
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                walk_expr(stmt.subject)
                for case in stmt.cases:
                    if case.guard is not None:
                        walk_expr(case.guard)
                    walk_stmts(case.body)
            else:
                for child in ast.iter_child_nodes(stmt):
                    walk_expr(child)

    walk_stmts(func.body)
    return stores, outer_decls, uses_locals


def _collect_direct_imports(stmts: list[ast.stmt]) -> list[tuple[str, int, int]]:
    """Collect direct imports (name, alias_lineno, stmt_lineno) without descending into nested def/class."""
    found: list[tuple[str, int, int]] = []

    def walk(body: list[ast.stmt]) -> None:
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    if alias.asname is not None and alias.asname == alias.name:
                        continue  # PEP 484 explicit re-export
                    bound = alias.asname if alias.asname else alias.name.split(".", 1)[0]
                    found.append((bound, getattr(alias, "lineno", stmt.lineno), stmt.lineno))
            elif isinstance(stmt, ast.ImportFrom):
                if stmt.module == "__future__":
                    continue
                for alias in stmt.names:
                    if alias.name == "*":
                        continue
                    if alias.asname is not None and alias.asname == alias.name:
                        continue  # PEP 484 explicit re-export
                    bound = alias.asname if alias.asname else alias.name
                    found.append((bound, getattr(alias, "lineno", stmt.lineno), stmt.lineno))
            elif isinstance(stmt, ast.If):
                walk(stmt.body)
                walk(stmt.orelse)
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)):
                walk(stmt.body)
                if hasattr(stmt, "orelse"):
                    walk(stmt.orelse)
            elif isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
                walk(stmt.body)
                for h in stmt.handlers:
                    walk(h.body)
                walk(stmt.orelse)
                walk(stmt.finalbody)
            elif hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    walk(case.body)

    walk(stmts)
    return found


def check_python_files(
    root: pathlib.Path,
    all_files: list[str],
    candidates: list[str],
    allow_paths: list[str],
) -> tuple[list[str], int]:
    errors: list[str] = []
    parsed_count = 0

    # Collect cross-file imported/attribute private names across all .py files so cross-module _helpers aren't false-flagged
    cross_file_refs: dict[str, set[str]] = {}
    all_py = [rel for rel in all_files if rel.endswith(".py") and not _path_skipped(rel)]
    trees: dict[str, tuple[ast.Module, list[str]]] = {}
    for rel in all_py:
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        try:
            src = p.read_text(encoding="utf-8", errors="replace")
            tree = ast.parse(src, filename=rel)
        except (OSError, SyntaxError):
            continue
        trees[rel] = (tree, src.splitlines())
        refs: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name.startswith("_"):
                        refs.add(alias.name)
            elif isinstance(node, ast.Attribute) and node.attr.startswith("_"):
                refs.add(node.attr)
        for name in refs:
            cross_file_refs.setdefault(name, set()).add(rel)

    cand_set = set(candidates)
    for rel in all_py:
        if rel not in cand_set or _matches_allow(rel, allow_paths) or rel not in trees:
            continue
        tree, lines = trees[rel]
        parsed_count += 1
        dunder_all = _extract_dunder_all(tree)
        is_init = pathlib.PurePosixPath(rel).name == "__init__.py"

        all_loads = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
        all_loads |= _collect_annotation_string_names(tree)
        all_loads |= dunder_all

        # A. Module-level unused imports (skip __init__.py)
        if not is_init:
            seen_mod_imp: set[str] = set()
            for bound, alias_ln, stmt_ln in _collect_direct_imports(tree.body):
                if bound in seen_mod_imp or bound in all_loads:
                    continue
                if _line_has_noqa(lines, alias_ln, "F401") or _line_has_noqa(lines, stmt_ln, "F401"):
                    continue
                seen_mod_imp.add(bound)
                errors.append(
                    f"{rel}:{alias_ln}: unused Python import '{bound}' -> remove import (or add '# noqa: F401' if intentional side-effect)"
                )

        # B. Function-level unused imports & unused local variables
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            sub_loads = {n.id for n in ast.walk(node) if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
            sub_loads |= _collect_annotation_string_names(node)

            if not is_init:
                seen_fn_imp: set[str] = set()
                for bound, alias_ln, stmt_ln in _collect_direct_imports(node.body):
                    if bound in seen_fn_imp or bound in sub_loads:
                        continue
                    if _line_has_noqa(lines, alias_ln, "F401") or _line_has_noqa(lines, stmt_ln, "F401"):
                        continue
                    seen_fn_imp.add(bound)
                    errors.append(
                        f"{rel}:{alias_ln}: unused Python import '{bound}' in {node.name}() -> remove import"
                    )

            stores, outer_decls, uses_locals = _collect_direct_body_stores(node)
            if not uses_locals:
                seen_var: set[str] = set()
                for vname, vline in stores:
                    if vname in seen_var or vname.startswith("_") or vname in outer_decls or vname in sub_loads:
                        continue
                    if _line_has_noqa(lines, vline, "F841"):
                        continue
                    seen_var.add(vname)
                    errors.append(
                        f"{rel}:{vline}: unused local variable '{vname}' in {node.name}() -> remove or prefix with '_'"
                    )

        # C. Dead unreferenced private top-level functions
        top_private_fns = [
            stmt
            for stmt in tree.body
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef))
            and stmt.name.startswith("_")
            and not (stmt.name.startswith("__") and stmt.name.endswith("__"))
            and not stmt.decorator_list
            and stmt.name not in dunder_all
        ]
        if top_private_fns:
            # Map each top-level stmt to the names/attrs/strings it references
            stmt_refs: list[tuple[ast.stmt, set[str]]] = []
            for stmt in tree.body:
                refs_in_stmt: set[str] = set()
                for sub in ast.walk(stmt):
                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load):
                        refs_in_stmt.add(sub.id)
                    elif isinstance(sub, ast.Attribute):
                        refs_in_stmt.add(sub.attr)
                    elif isinstance(sub, ast.Constant) and isinstance(sub.value, str) and sub.value.startswith("_"):
                        refs_in_stmt.add(sub.value)
                stmt_refs.append((stmt, refs_in_stmt))

            for fn in top_private_fns:
                if _line_has_noqa(lines, fn.lineno, "F811"):
                    continue
                referenced_in_file = any(fn.name in rset for stmt, rset in stmt_refs if stmt is not fn)
                other_files = cross_file_refs.get(fn.name, set()) - {rel}
                if not referenced_in_file and not other_files:
                    errors.append(
                        f"{rel}:{fn.lineno}: dead unreferenced private function '{fn.name}' -> delete unused helper or wire caller"
                    )

    return errors, parsed_count


# --- 4. Rust suppression, orphan .rs, and Cargo [dependencies] hygiene ---

def _rust_prod_src(rel: str) -> bool:
    p = pathlib.PurePosixPath(rel)
    parts = p.parts
    if "src" not in parts:
        return False
    if any(part in ("tests", "benches", "examples", "third_party", "target") for part in parts):
        return False
    if p.name.endswith(("_test.rs", "tests.rs")):
        return False
    return True


def _check_rust_allows_in_file(rel: str, raw: str) -> list[str]:
    errs: list[str] = []
    raw_lines = raw.splitlines()
    cleaned_lines = strip_c_like_comments(raw, nested_block=True).splitlines()

    in_cfg_test = False
    pending_cfg_test = False
    cfg_brace_depth = 0

    for idx, clean_ln in enumerate(cleaned_lines):
        lineno = idx + 1
        stripped = clean_ln.strip()

        if not in_cfg_test and RUST_CFG_TEST_RE.search(clean_ln):
            pending_cfg_test = True

        # Check blanket file-level #![allow(...)] regardless of cfg_test (always applies to entire file)
        for m in RUST_BLANKET_ALLOW_RE.finditer(clean_ln):
            if RUST_BLANKET_LINTS_RE.search(m.group(1)):
                errs.append(
                    f"{rel}:{lineno}: blanket file-level {m.group(0).strip()} in production Rust -> "
                    "remove blanket suppression and delete dead items"
                )

        if not in_cfg_test and not pending_cfg_test:
            for m in RUST_ITEM_ALLOW_RE.finditer(clean_ln):
                if RUST_ITEM_LINTS_RE.search(m.group(1)):
                    window = raw_lines[max(0, idx - 2) : idx + 1]
                    if not any(WHY_COMMENT_RE.search(w) for w in window):
                        errs.append(
                            f"{rel}:{lineno}: unjustified {m.group(0).strip()} in production Rust -> "
                            "delete dead code or add '// WHY:' / '// INVARIANT:' comment on same or preceding 2 lines"
                        )

        # Update #[cfg(test)] scope tracking
        if pending_cfg_test and not in_cfg_test:
            opens = clean_ln.count("{")
            closes = clean_ln.count("}")
            if opens > 0:
                cfg_brace_depth = opens - closes
                pending_cfg_test = False
                in_cfg_test = cfg_brace_depth > 0
            elif stripped and not stripped.startswith("#[") and ";" in clean_ln:
                pending_cfg_test = False
        elif in_cfg_test:
            cfg_brace_depth += clean_ln.count("{") - clean_ln.count("}")
            if cfg_brace_depth <= 0:
                in_cfg_test = False
                cfg_brace_depth = 0

    return errs


def check_rust_repo(
    root: pathlib.Path,
    all_files: list[str],
    candidates: list[str],
    allow_paths: list[str],
    allow_unused_deps: list[str],
) -> tuple[list[str], int]:
    cargo_tomls = [
        rel
        for rel in all_files
        if pathlib.PurePosixPath(rel).name == "Cargo.toml" and not _path_skipped(rel)
    ]
    if not cargo_tomls:
        return [], 0

    errors: list[str] = []
    checked_rs = 0
    cand_set = set(candidates)
    allow_deps_norm = {d.strip().lower().replace("-", "_") for d in allow_unused_deps if d.strip()}

    # A & B. Blanket and unjustified #[allow(...)] in production src/
    for rel in candidates:
        if not rel.endswith(".rs") or _path_skipped(rel) or _matches_allow(rel, allow_paths):
            continue
        if not _rust_prod_src(rel):
            continue
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        checked_rs += 1
        raw = p.read_text(encoding="utf-8", errors="replace")
        errors.extend(_check_rust_allows_in_file(rel, raw))

    # C & D. Per-crate orphan .rs files & unused direct [dependencies]
    for c_rel in cargo_tomls:
        c_path = root / c_rel
        if not c_path.is_file() or c_path.is_symlink() or tomllib is None:
            continue
        try:
            cdata = tomllib.loads(c_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(cdata.get("package"), dict):
            continue

        crate_dir_rel = pathlib.PurePosixPath(c_rel).parent
        crate_prefix = "" if str(crate_dir_rel) == "." else str(crate_dir_rel) + "/"
        src_prefix = crate_prefix + "src/"

        crate_src_rs = [
            rel
            for rel in all_files
            if rel.startswith(src_prefix) and rel.endswith(".rs") and not _path_skipped(rel)
        ]
        if not crate_src_rs:
            continue

        # Read comment-stripped text for all crate src/ files + build.rs + manifest-declared paths
        declared_paths: set[str] = set()
        if isinstance(cdata.get("lib"), dict) and isinstance(cdata["lib"].get("path"), str):
            declared_paths.add((crate_dir_rel / cdata["lib"]["path"]).as_posix())
        if isinstance(cdata.get("package"), dict) and isinstance(cdata["package"].get("build"), str):
            declared_paths.add((crate_dir_rel / cdata["package"]["build"]).as_posix())
        for sec in ("bin", "example", "test", "bench"):
            entries = cdata.get(sec, [])
            if isinstance(entries, list):
                for item in entries:
                    if isinstance(item, dict) and isinstance(item.get("path"), str):
                        declared_paths.add((crate_dir_rel / item["path"]).as_posix())

        cleaned_by_rel: dict[str, str] = {}
        for rel in crate_src_rs:
            fp = root / rel
            if fp.is_file() and not fp.is_symlink():
                cleaned_by_rel[rel] = strip_c_like_comments(
                    fp.read_text(encoding="utf-8", errors="replace"), nested_block=True
                )

        build_rs_rel = crate_prefix + "build.rs"
        build_rs_cleaned = ""
        if (root / build_rs_rel).is_file():
            build_rs_cleaned = strip_c_like_comments(
                (root / build_rs_rel).read_text(encoding="utf-8", errors="replace"), nested_block=True
            )

        # Collect all mod declarations, #[path = ...] targets, and include!(...) targets across crate
        mods_by_file: dict[str, set[str]] = {}
        explicit_path_refs: set[str] = set(declared_paths)
        explicit_basenames: set[str] = set()
        for rel, cleaned in cleaned_by_rel.items():
            mods_by_file[rel] = set(RUST_MOD_DECL_RE.findall(cleaned))
            rel_dir = pathlib.PurePosixPath(rel).parent
            for pm in RUST_PATH_ATTR_RE.finditer(cleaned):
                ref_p = pm.group(1)
                explicit_path_refs.add(os.path.normpath((rel_dir / ref_p).as_posix()))
                explicit_basenames.add(pathlib.PurePosixPath(ref_p).name)
            for im in RUST_INCLUDE_RE.finditer(cleaned):
                inc_p = im.group(1) or im.group(2)
                if inc_p:
                    explicit_path_refs.add(os.path.normpath((rel_dir / inc_p).as_posix()))
                    explicit_basenames.add(pathlib.PurePosixPath(inc_p).name)

        # Also scan crate tests/ for #[path = ...] pointing into src/
        tests_prefix = crate_prefix + "tests/"
        for rel in all_files:
            if rel.startswith(tests_prefix) and rel.endswith(".rs") and (root / rel).is_file():
                tclean = strip_c_like_comments(
                    (root / rel).read_text(encoding="utf-8", errors="replace"), nested_block=True
                )
                tdir = pathlib.PurePosixPath(rel).parent
                for pm in RUST_PATH_ATTR_RE.finditer(tclean):
                    explicit_path_refs.add(os.path.normpath((tdir / pm.group(1)).as_posix()))

        # C. Orphan .rs files under crate src/
        for rel in crate_src_rs:
            if rel not in cand_set or _matches_allow(rel, allow_paths):
                continue
            sub_rel = rel[len(src_prefix) :]
            sub_p = pathlib.PurePosixPath(sub_rel)
            if sub_p.name in ("lib.rs", "main.rs", "mod.rs", "build.rs"):
                continue
            if sub_p.parts and sub_p.parts[0] == "bin":
                continue
            if os.path.normpath(rel) in explicit_path_refs or sub_p.name in explicit_basenames:
                continue
            stem = sub_p.stem
            # Determine candidate parent files where `mod <stem>;` can legally live
            parent_candidates: list[str] = [src_prefix + "lib.rs", src_prefix + "main.rs"]
            parent_candidates.extend(r for r in crate_src_rs if r.startswith(src_prefix + "bin/"))
            if len(sub_p.parts) >= 2:
                parent_dir = pathlib.PurePosixPath(rel).parent
                parent_candidates.append((parent_dir / "mod.rs").as_posix())
                parent_candidates.append(parent_dir.as_posix() + ".rs")
                # Walk up ancestor mod.rs / <dir>.rs for inline nested `mod a { mod b; }`
                cur = parent_dir.parent
                while str(cur) not in (".", "") and (cur.as_posix() + "/").startswith(src_prefix):
                    parent_candidates.append((cur / "mod.rs").as_posix())
                    parent_candidates.append(cur.as_posix() + ".rs")
                    cur = cur.parent
            declared = any(stem in mods_by_file.get(pc, set()) for pc in parent_candidates)
            if not declared:
                errors.append(
                    f"{rel}: orphan Rust source file (not declared via 'mod {stem};', #[path], or Cargo.toml) -> "
                    "wire module or delete dead file"
                )

        # D. Unused direct [dependencies] in member Cargo.toml
        if c_rel in cand_set and not _matches_allow(c_rel, allow_paths):
            deps = cdata.get("dependencies", {})
            if isinstance(deps, dict) and deps:
                crate_code_blob = "\n".join(cleaned_by_rel.values()) + "\n" + build_rs_cleaned
                for dep_name in sorted(deps.keys()):
                    norm_ident = dep_name.replace("-", "_")
                    if norm_ident.lower() in allow_deps_norm or dep_name.lower() in allow_deps_norm:
                        continue
                    if not re.search(rf"\b{re.escape(norm_ident)}\b", crate_code_blob):
                        errors.append(
                            f"{c_rel}: unused direct dependency '{dep_name}' (ident '{norm_ident}' never appears in src/ or build.rs) -> "
                            "remove from [dependencies] or allowlist feature-pin in [dead_code].allow_unused_deps"
                        )

    return errors, checked_rs


# --- 5. TypeScript / JavaScript hygiene (tsconfig flags + orphan files + ref graph) ---

TS_IMPORT_PATTERNS = (
    re.compile(r"""\b(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?['"]([^'"]+)['"]"""),
    re.compile(r"""\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)"""),
    re.compile(r"""\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)"""),
    re.compile(r"""new\s+URL\s*\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""(?:src|href)\s*=\s*['"]([^'"]+)['"]"""),
)
TS_GLOB_RE = re.compile(r"""import\.meta\.glob\s*(?:<[^>]*>)?\s*\(\s*['"]([^'"]+)['"]""")


def _load_tsconfig_merged(root: pathlib.Path, rel: str, seen: set[str] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (raw_doc, merged_compiler_options) following local relative extends chains."""
    if seen is None:
        seen = set()
    norm = os.path.normpath(rel)
    if norm in seen:
        return {}, {}
    seen.add(norm)
    p = root / norm
    if not p.is_file():
        return {}, {}
    try:
        doc = parse_jsonc(p.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return {}, {}
    if not isinstance(doc, dict):
        return {}, {}
    merged: dict[str, Any] = {}
    extends_val = doc.get("extends")
    extends_list = [extends_val] if isinstance(extends_val, str) else (extends_val if isinstance(extends_val, list) else [])
    for ext in extends_list:
        if not isinstance(ext, str):
            continue
        if ext.startswith("."):
            base_dir = pathlib.PurePosixPath(norm).parent
            cand = os.path.normpath((base_dir / ext).as_posix())
            if not (root / cand).is_file() and (root / (cand + ".json")).is_file():
                cand = cand + ".json"
            _, parent_opts = _load_tsconfig_merged(root, cand, seen)
            merged.update(parent_opts)
        elif "strictest" in ext:
            merged.setdefault("noUnusedLocals", True)
            merged.setdefault("noUnusedParameters", True)
    opts = doc.get("compilerOptions")
    if isinstance(opts, dict):
        merged.update(opts)
    return doc, merged


def _is_ts_test_file(rel: str) -> bool:
    p = pathlib.PurePosixPath(rel)
    name = p.name.lower()
    if any(part.lower() in ("tests", "test", "__tests__", "__mocks__") for part in p.parts[:-1]):
        return True
    return bool(re.search(r"[._](?:test|spec)\.[cm]?[jt]sx?$", name))


def _is_ts_entrypoint(rel: str) -> bool:
    p = pathlib.PurePosixPath(rel)
    name = p.name
    low_name = name.lower()
    if low_name.endswith(".d.ts") or re.search(r"\.(?:stories|config)\.[cm]?[jt]sx?$", low_name):
        return True
    if p.stem.lower() in TS_ENTRY_NAMES:
        return True
    if any(part.lower() in TS_ENTRY_DIRS for part in p.parts[:-1]):
        return True
    return False


def _resolve_ts_specifier(
    spec: str,
    from_rel: str,
    src_file_set: set[str],
    src_by_suffix: dict[str, list[str]],
) -> set[str]:
    matched: set[str] = set()
    clean = spec.split("?", 1)[0].split("#", 1)[0]
    if not clean or clean.startswith(("http://", "https://", "data:", "mailto:", "node:")):
        return matched

    def try_base(base_posix: str) -> None:
        base_norm = os.path.normpath(base_posix).lstrip("./")
        if base_norm in src_file_set:
            matched.add(base_norm)
            return
        # Handle TypeScript ESM `.js`/`.jsx`/`.mjs` -> `.ts`/`.tsx`/`.mts`
        stem_no_ext = re.sub(r"\.(?:[cm]?js|jsx)$", "", base_norm)
        for cand_base in (base_norm, stem_no_ext):
            for ext in TS_JS_ALL_EXTS:
                c = cand_base + ext
                if c in src_file_set:
                    matched.add(c)
            for ext in TS_JS_ALL_EXTS:
                c = cand_base + "/index" + ext
                if c in src_file_set:
                    matched.add(c)

    if clean.startswith("."):
        parent = pathlib.PurePosixPath(from_rel).parent
        try_base((parent / clean).as_posix())
    elif clean.startswith("/"):
        try_base(clean.lstrip("/"))
    else:
        # Handle path aliases like @/foo/bar, ~/foo/bar, $lib/foo, or package subpath imports
        alias_sub = re.sub(r"^(?:@/|~/|\$lib/|#/)", "", clean)
        alias_sub = re.sub(r"\.(?:[cm]?js|jsx)$", "", alias_sub)
        if alias_sub:
            for suffix_cand in (alias_sub, alias_sub + "/index"):
                for target in src_by_suffix.get(suffix_cand, ()):
                    matched.add(target)
    return matched


def check_ts_js_repo(
    root: pathlib.Path,
    all_files: list[str],
    candidates: list[str],
    allow_paths: list[str],
    allow_test_only: list[str],
    *,
    require_ts_unused_flags: bool,
) -> tuple[list[str], list[str], int]:
    """Return (ts_errors, ts_test_only_errors, ts_files_checked)."""
    has_js_manifest = any(
        (pathlib.PurePosixPath(rel).name == "package.json" or pathlib.PurePosixPath(rel).name.startswith("tsconfig"))
        and not _path_skipped(rel)
        for rel in all_files
    )
    if not has_js_manifest:
        return [], [], 0

    ts_errors: list[str] = []
    zombie_errors: list[str] = []
    cand_set = set(candidates)

    # A. tsconfig.json / tsconfig.base.json noUnusedLocals + noUnusedParameters
    if require_ts_unused_flags:
        tsconfig_targets: list[str] = []
        for rel in all_files:
            if _path_skipped(rel) or _matches_allow(rel, allow_paths):
                continue
            name = pathlib.PurePosixPath(rel).name
            if name in ("tsconfig.json", "tsconfig.base.json"):
                tsconfig_targets.append(rel)
        checked_tsconfigs: set[str] = set()
        for rel in list(tsconfig_targets):
            if rel not in cand_set or rel in checked_tsconfigs:
                continue
            doc, merged = _load_tsconfig_merged(root, rel)
            if not doc:
                continue
            # Pure solution tsconfig (`files: []` + `references: [...]` with no compilerOptions): inspect referenced configs
            if (
                isinstance(doc.get("files"), list)
                and len(doc["files"]) == 0
                and isinstance(doc.get("references"), list)
                and not doc.get("compilerOptions")
            ):
                base_dir = pathlib.PurePosixPath(rel).parent
                for ref in doc["references"]:
                    if isinstance(ref, dict) and isinstance(ref.get("path"), str):
                        ref_rel = os.path.normpath((base_dir / ref["path"]).as_posix())
                        if not ref_rel.endswith(".json"):
                            ref_rel = os.path.normpath(ref_rel + "/tsconfig.json")
                        if (root / ref_rel).is_file() and ref_rel not in checked_tsconfigs:
                            tsconfig_targets.append(ref_rel)
                            cand_set.add(ref_rel)
                continue
            checked_tsconfigs.add(rel)
            missing = [
                flag
                for flag in ("noUnusedLocals", "noUnusedParameters")
                if merged.get(flag) is not True
            ]
            if missing:
                ts_errors.append(
                    f"{rel}: tsconfig missing {', '.join(f'{f}: true' for f in missing)} -> "
                    "enable in compilerOptions (or set [dead_code].require_ts_unused_flags = false)"
                )

    # B. Orphan & test-only TS/JS source files under src/
    src_ts_files = [
        rel
        for rel in all_files
        if not _path_skipped(rel)
        and "src" in pathlib.PurePosixPath(rel).parts[:-1]
        and rel.endswith(TS_JS_EXTS)
        and not _is_ts_test_file(rel)
    ]
    if not src_ts_files:
        return ts_errors, zombie_errors, 0

    src_file_set = set(src_ts_files)
    # Build suffix index under `src/` for alias resolution (`@/foo/bar` -> `.../src/foo/bar.ts`)
    src_by_suffix: dict[str, list[str]] = {}
    for rel in src_ts_files:
        parts = pathlib.PurePosixPath(rel).parts
        src_idx = max(i for i, pt in enumerate(parts[:-1]) if pt == "src")
        after_src = "/".join(parts[src_idx + 1 :])
        no_ext = re.sub(r"\.[^.]+$", "", after_src)
        src_by_suffix.setdefault(no_ext, []).append(rel)
        if len(parts) > src_idx + 2:
            # Also index `<pkg_name>/<after_src>` for workspace package imports
            pkg_hint = parts[src_idx - 1] if src_idx > 0 else ""
            if pkg_hint:
                src_by_suffix.setdefault(f"{pkg_hint}/{no_ext}", []).append(rel)

    prod_refs: dict[str, set[str]] = {rel: set() for rel in src_ts_files}
    test_refs: dict[str, set[str]] = {rel: set() for rel in src_ts_files}

    ref_exts = (
        ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts",
        ".astro", ".svelte", ".vue", ".html", ".json", ".toml", ".yml", ".yaml", ".sh", ".py",
    )
    for rel in all_files:
        if _path_skipped(rel):
            continue
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        name = p.name
        if not (rel.endswith(ref_exts) or name in ("Dockerfile", "Makefile")):
            continue
        try:
            raw_b = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_b[:4096]:
            continue
        text = raw_b.decode("utf-8", errors="replace")
        is_test = _is_ts_test_file(rel)
        is_code = rel.endswith(TS_JS_ALL_EXTS + (".astro", ".svelte", ".vue"))
        scan_text = strip_c_like_comments(text, nested_block=False) if is_code else text

        referenced: set[str] = set()
        if is_code or rel.endswith(".html"):
            for rx in TS_IMPORT_PATTERNS:
                for m in rx.finditer(scan_text):
                    referenced |= _resolve_ts_specifier(m.group(1), rel, src_file_set, src_by_suffix)
            for gm in TS_GLOB_RE.finditer(scan_text):
                pat = os.path.normpath((pathlib.PurePosixPath(rel).parent / gm.group(1)).as_posix()).lstrip("./")
                for cand in src_ts_files:
                    if fnmatch.fnmatch(cand, pat):
                        referenced.add(cand)
        else:
            # Config / manifest files (package.json, vite/astro/wrangler/Dockerfile/scripts)
            for cand in src_ts_files:
                if cand in scan_text:
                    referenced.add(cand)
                else:
                    # Also match path relative to package directory (e.g. `src/cli.ts` in `packages/a/package.json`)
                    pdir = pathlib.PurePosixPath(rel).parent
                    prefix = "" if str(pdir) == "." else str(pdir) + "/"
                    if prefix and cand.startswith(prefix):
                        sub = cand[len(prefix) :]
                        if sub in scan_text or re.sub(r"\.[^.]+$", "", sub) in scan_text:
                            referenced.add(cand)

        referenced.discard(rel)
        bucket = test_refs if is_test else prod_refs
        for target in referenced:
            bucket[target].add(rel)

    checked = 0
    for rel in src_ts_files:
        if rel not in cand_set or _matches_allow(rel, allow_paths) or _is_ts_entrypoint(rel):
            continue
        checked += 1
        p_refs = prod_refs[rel]
        t_refs = test_refs[rel]
        if not p_refs and not t_refs:
            ts_errors.append(
                f"{rel}: orphan TS/JS source file (0 inbound references) -> wire caller, delete dead file, or allowlist in [dead_code].allow_paths"
            )
        elif not p_refs and t_refs and not _matches_allow(rel, allow_test_only):
            sample_t = ", ".join(sorted(t_refs)[:3])
            zombie_errors.append(
                f"{rel}: test-only zombie source file (0 prod callers; only referenced by {sample_t}) -> "
                "delete dead code, move helper into tests/, or allowlist intentional test double in [dead_code].allow_test_only"
            )

    return ts_errors, zombie_errors, checked


# --- 6. Test-only zombie source files (.py & .swift) ---

def _is_py_test_file(rel: str) -> bool:
    p = pathlib.PurePosixPath(rel)
    if any(part.lower() in ("tests", "test") for part in p.parts[:-1]):
        return True
    return p.name.startswith("test_") or p.name.endswith("_test.py") or p.name == "conftest.py"


def check_py_test_only_zombies(
    root: pathlib.Path,
    all_files: list[str],
    candidates: list[str],
    allow_paths: list[str],
    allow_test_only: list[str],
) -> list[str]:
    src_py = [
        rel
        for rel in all_files
        if not _path_skipped(rel)
        and "src" in pathlib.PurePosixPath(rel).parts[:-1]
        and rel.endswith(".py")
        and not _is_py_test_file(rel)
        and pathlib.PurePosixPath(rel).name not in PY_ENTRY_NAMES
    ]
    if not src_py:
        return []

    # Map possible module dotted names to each src .py file
    mod_to_file: dict[str, str] = {}
    file_mod_keys: dict[str, set[str]] = {}
    for rel in src_py:
        parts = pathlib.PurePosixPath(rel).parts
        src_idx = max(i for i, pt in enumerate(parts[:-1]) if pt == "src")
        after = list(parts[src_idx + 1 :])
        after[-1] = pathlib.PurePosixPath(after[-1]).stem
        dotted = ".".join(after)
        keys = {dotted, "src." + dotted}
        if len(after) == 1:
            keys.add(after[0])
        file_mod_keys[rel] = keys
        for k in keys:
            mod_to_file[k] = rel

    prod_refs: dict[str, set[str]] = {rel: set() for rel in src_py}
    test_refs: dict[str, set[str]] = {rel: set() for rel in src_py}

    all_py = [rel for rel in all_files if rel.endswith(".py") and not _path_skipped(rel)]
    for rel in all_py:
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=rel)
        except (OSError, SyntaxError):
            continue
        is_test = _is_py_test_file(rel)
        bucket = test_refs if is_test else prod_refs

        # Determine package dotted prefix for relative imports
        rparts = pathlib.PurePosixPath(rel).parts
        pkg_parts: list[str] = []
        if "src" in rparts[:-1]:
            si = max(i for i, pt in enumerate(rparts[:-1]) if pt == "src")
            pkg_parts = list(rparts[si + 1 : -1])

        def mark_mod(mod_name: str) -> None:
            target = mod_to_file.get(mod_name)
            if target and target != rel:
                bucket[target].add(rel)

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    mark_mod(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    up = node.level - 1
                    base = pkg_parts[: len(pkg_parts) - up] if up <= len(pkg_parts) else []
                    if node.module:
                        base = base + node.module.split(".")
                    if base:
                        mark_mod(".".join(base))
                    for alias in node.names:
                        if alias.name != "*":
                            mark_mod(".".join(base + [alias.name]))
                elif node.module:
                    mark_mod(node.module)
                    for alias in node.names:
                        if alias.name != "*":
                            mark_mod(f"{node.module}.{alias.name}")

    # Check non-Python prod manifests/configs (pyproject.toml, Dockerfile, scripts, etc.)
    for rel in all_files:
        if _path_skipped(rel) or rel.endswith(".py"):
            continue
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        if not (rel.endswith((".toml", ".yml", ".yaml", ".json", ".sh", ".cfg", ".ini")) or p.name in ("Dockerfile", "Makefile")):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for cand, keys in file_mod_keys.items():
            if cand in text or any(re.search(rf"\b{re.escape(k)}\b", text) for k in keys):
                prod_refs[cand].add(rel)

    errors: list[str] = []
    cand_set = set(candidates)
    for rel in src_py:
        if rel not in cand_set or _matches_allow(rel, allow_paths) or _matches_allow(rel, allow_test_only):
            continue
        if not prod_refs[rel] and test_refs[rel]:
            sample_t = ", ".join(sorted(test_refs[rel])[:3])
            errors.append(
                f"{rel}: test-only zombie Python source file (0 prod callers; only referenced by {sample_t}) -> "
                "delete dead code, move helper into tests/, or allowlist in [dead_code].allow_test_only"
            )
    return errors


def _is_swift_test_file(rel: str) -> bool:
    p = pathlib.PurePosixPath(rel)
    if any(part in ("Tests", "Previews") or part.endswith("Tests") for part in p.parts[:-1]):
        return True
    return p.name.endswith(("Tests.swift", "Test.swift"))


def check_swift_test_only_zombies(
    root: pathlib.Path,
    all_files: list[str],
    candidates: list[str],
    allow_paths: list[str],
    allow_test_only: list[str],
) -> list[str]:
    all_swift = [rel for rel in all_files if rel.endswith(".swift") and not _path_skipped(rel)]
    if not all_swift:
        return []

    cleaned_swift: dict[str, str] = {}
    for rel in all_swift:
        p = root / rel
        if p.is_file() and not p.is_symlink():
            cleaned_swift[rel] = strip_c_like_comments(
                p.read_text(encoding="utf-8", errors="replace"), nested_block=True
            )

    prod_swift = {r: t for r, t in cleaned_swift.items() if not _is_swift_test_file(r)}
    test_swift = {r: t for r, t in cleaned_swift.items() if _is_swift_test_file(r)}
    if not test_swift:
        return []

    # Config/plist files that may reference Swift class names dynamically
    meta_blobs: list[str] = []
    for rel in all_files:
        if _path_skipped(rel):
            continue
        if rel.endswith((".plist", ".yml", ".yaml", ".storyboard", ".xib")):
            p = root / rel
            if p.is_file() and not p.is_symlink():
                meta_blobs.append(p.read_text(encoding="utf-8", errors="replace"))
    meta_text = "\n".join(meta_blobs)

    errors: list[str] = []
    cand_set = set(candidates)
    for rel, src in prod_swift.items():
        if rel not in cand_set or _matches_allow(rel, allow_paths) or _matches_allow(rel, allow_test_only):
            continue
        p = pathlib.PurePosixPath(rel)
        if not any(part in ("src", "Sources") for part in p.parts[:-1]):
            continue
        if p.name in ("main.swift", "Package.swift") or p.name.endswith("App.swift") or "+" in p.name:
            continue
        if SWIFT_RUNTIME_ENTRY_RE.search(src):
            continue
        if re.search(r"^\s*(?:public\s+|internal\s+)?extension\s+", src, re.MULTILINE):
            # File extends existing types; don't judge solely on new nominal types
            continue
        declared = sorted(set(SWIFT_TYPE_DECL_RE.findall(src)))
        if not declared:
            continue
        sym_re = re.compile(r"\b(?:" + "|".join(re.escape(sym) for sym in declared) + r")\b")
        if sym_re.search(meta_text):
            continue
        has_prod_ref = any(sym_re.search(other_src) for other_rel, other_src in prod_swift.items() if other_rel != rel)
        if has_prod_ref:
            continue
        test_callers = [trel for trel, tsrc in test_swift.items() if sym_re.search(tsrc)]
        if test_callers:
            sample_t = ", ".join(sorted(test_callers)[:3])
            errors.append(
                f"{rel}: test-only zombie Swift source file ({', '.join(declared[:3])}; 0 prod callers, only used by {sample_t}) -> "
                "delete dead code, move into Tests/, or allowlist intentional test double in [dead_code].allow_test_only"
            )
    return errors


# --- 7. Swift / Apple project.yml app target unused framework dependencies ---

def _parse_project_yml_targets(text: str) -> dict[str, dict[str, Any]]:
    """Minimal indentation-aware parser for XcodeGen project.yml `targets:` blocks (stdlib only)."""
    lines = text.splitlines()
    targets: dict[str, dict[str, Any]] = {}
    in_targets = False
    targets_indent = -1
    cur_target: str | None = None
    target_indent = -1
    cur_section: str | None = None
    section_indent = -1
    cur_dep_item: dict[str, str] | None = None

    def strip_yaml_comment(s: str) -> str:
        in_s = False
        in_d = False
        for i, ch in enumerate(s):
            if ch == "'" and not in_d:
                in_s = not in_s
            elif ch == '"' and not in_s:
                in_d = not in_d
            elif ch == "#" and not in_s and not in_d and (i == 0 or s[i - 1].isspace()):
                return s[:i].rstrip()
        return s.rstrip()

    for raw in lines:
        cleaned = strip_yaml_comment(raw)
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        s = cleaned.strip()

        if not in_targets:
            if s == "targets:":
                in_targets = True
                targets_indent = indent
            continue

        if indent <= targets_indent and not s.startswith("-"):
            break

        if cur_target is None or (indent == target_indent and s.endswith(":") and not s.startswith("-")):
            if s.endswith(":") and not s.startswith("-"):
                cur_target = s[:-1].strip().strip("\"'")
                target_indent = indent
                cur_section = None
                cur_dep_item = None
                targets[cur_target] = {"type": "", "sources": [], "dependencies": []}
                continue

        if cur_target is None:
            continue

        if indent <= target_indent:
            if s.endswith(":") and not s.startswith("-"):
                cur_target = s[:-1].strip().strip("\"'")
                target_indent = indent
                cur_section = None
                cur_dep_item = None
                targets[cur_target] = {"type": "", "sources": [], "dependencies": []}
            continue

        # Target-level keys
        if cur_section is not None and indent <= section_indent and not s.startswith("-"):
            cur_section = None
            cur_dep_item = None

        if cur_section is None:
            if s.startswith("type:"):
                targets[cur_target]["type"] = s.split(":", 1)[1].strip().strip("\"'")
            elif s == "sources:":
                cur_section = "sources"
                section_indent = indent
            elif s.startswith("sources:"):
                val = s.split(":", 1)[1].strip().strip("\"'")
                if val and not val.startswith("["):
                    targets[cur_target]["sources"].append(val)
                elif val.startswith("[") and val.endswith("]"):
                    for tok in val[1:-1].split(","):
                        tok = tok.strip().strip("\"'")
                        if tok:
                            targets[cur_target]["sources"].append(tok)
            elif s == "dependencies:":
                cur_section = "dependencies"
                section_indent = indent
            continue

        if cur_section == "sources":
            if s.startswith("- "):
                item = s[2:].strip()
                if item.startswith("path:"):
                    val = item.split(":", 1)[1].strip().strip("\"'")
                    if val:
                        targets[cur_target]["sources"].append(val)
                elif ":" not in item:
                    targets[cur_target]["sources"].append(item.strip("\"'"))
            elif s.startswith("path:"):
                val = s.split(":", 1)[1].strip().strip("\"'")
                if val:
                    targets[cur_target]["sources"].append(val)

        elif cur_section == "dependencies":
            if s.startswith("- "):
                item = s[2:].strip()
                cur_dep_item = {}
                targets[cur_target]["dependencies"].append(cur_dep_item)
                if item.startswith("{") and item.endswith("}"):
                    for pair in item[1:-1].split(","):
                        if ":" in pair:
                            k, v = pair.split(":", 1)
                            cur_dep_item[k.strip()] = v.strip().strip("\"'")
                elif ":" in item:
                    k, v = item.split(":", 1)
                    cur_dep_item[k.strip()] = v.strip().strip("\"'")
            elif cur_dep_item is not None and ":" in s:
                k, v = s.split(":", 1)
                cur_dep_item[k.strip()] = v.strip().strip("\"'")

    return targets


def check_swift_project_yml(
    root: pathlib.Path,
    all_files: list[str],
    candidates: list[str],
    allow_paths: list[str],
    allow_unused_deps: list[str],
) -> tuple[list[str], int]:
    proj_ymls = [
        rel
        for rel in all_files
        if pathlib.PurePosixPath(rel).name == "project.yml" and not _path_skipped(rel)
    ]
    if not proj_ymls:
        return [], 0

    errors: list[str] = []
    checked_targets = 0
    cand_set = set(candidates)
    allow_norm = {d.strip().lower() for d in allow_unused_deps if d.strip()}

    for rel in proj_ymls:
        if rel not in cand_set or _matches_allow(rel, allow_paths):
            continue
        p = root / rel
        if not p.is_file() or p.is_symlink():
            continue
        targets = _parse_project_yml_targets(p.read_text(encoding="utf-8", errors="replace"))
        proj_dir = p.parent

        for tname, tinfo in targets.items():
            ttype = str(tinfo.get("type", "")).lower()
            if not (ttype.startswith("application") or ttype in ("watchapp", "watchapp2")):
                continue
            checked_targets += 1
            src_entries = tinfo.get("sources") or ["."]
            src_blobs: list[str] = []
            for s_rel in src_entries:
                s_path = (proj_dir / s_rel).resolve()
                if s_path.is_file() and s_path.suffix.lower() in (".swift", ".m", ".mm", ".h"):
                    src_blobs.append(strip_c_like_comments(s_path.read_text(encoding="utf-8", errors="replace"), nested_block=True))
                elif s_path.is_dir():
                    for f in s_path.rglob("*"):
                        if not f.is_file() or f.is_symlink():
                            continue
                        if any(part in SKIP_PARTS or part in ("Tests",) or part.endswith("Tests") for part in f.parts):
                            continue
                        if f.suffix.lower() in (".swift", ".m", ".mm", ".h"):
                            src_blobs.append(
                                strip_c_like_comments(f.read_text(encoding="utf-8", errors="replace"), nested_block=True)
                            )
            if not src_blobs:
                continue
            target_code = "\n".join(src_blobs)

            def _is_imported(fw_name: str) -> bool:
                mod_ident = fw_name.replace("-", "_")
                imp_re = re.compile(
                    rf"(?:\bimport\s+(?:@\w+\s+)?(?:(?:class|struct|enum|protocol|func|var|typealias)\s+)?{re.escape(mod_ident)}\b|"
                    rf"#import\s*[<\"](?:{re.escape(fw_name)}|{re.escape(mod_ident)})/|"
                    rf"@import\s+{re.escape(mod_ident)}\b)"
                )
                return bool(imp_re.search(target_code))

            # Build transitive closure of internal framework targets required by directly-imported targets
            # (XcodeGen embeds dynamic framework closures at the app target level).
            imported_targets: set[str] = set()
            for dep in tinfo.get("dependencies", []):
                if isinstance(dep, dict) and "target" in dep:
                    tdep_name = dep["target"]
                    dep_type = str(targets.get(tdep_name, {}).get("type", "")).lower()
                    if dep_type in ("framework", "library.static", "library.dynamic") and _is_imported(tdep_name):
                        imported_targets.add(tdep_name)
            transitive_needed: set[str] = set()
            stack = list(imported_targets)
            while stack:
                cur = stack.pop()
                for sub_dep in targets.get(cur, {}).get("dependencies", []):
                    if isinstance(sub_dep, dict) and "target" in sub_dep:
                        sub_name = sub_dep["target"]
                        if sub_name not in transitive_needed:
                            transitive_needed.add(sub_name)
                            stack.append(sub_name)

            for dep in tinfo.get("dependencies", []):
                if not isinstance(dep, dict):
                    continue
                fw_name = ""
                is_internal_target = False
                if "sdk" in dep:
                    sdk_val = dep["sdk"]
                    if sdk_val.endswith(".framework"):
                        fw_name = pathlib.PurePosixPath(sdk_val).stem
                elif "framework" in dep:
                    fw_name = pathlib.PurePosixPath(dep["framework"]).stem
                elif "package" in dep:
                    fw_name = dep.get("product") or dep["package"]
                elif "target" in dep:
                    dep_t = targets.get(dep["target"], {})
                    dep_type = str(dep_t.get("type", "")).lower()
                    if dep_type in ("framework", "library.static", "library.dynamic"):
                        fw_name = dep["target"]
                        is_internal_target = True
                if not fw_name or fw_name.lower() in allow_norm:
                    continue
                if is_internal_target and fw_name in transitive_needed:
                    continue
                if not _is_imported(fw_name):
                    errors.append(
                        f"{rel}: app target '{tname}' links/embeds '{fw_name}' with 0 import references in its sources -> "
                        "remove unused dependency or allowlist in [dead_code].allow_unused_deps"
                    )

    return errors, checked_targets


# --- 8. Unreferenced scripts hygiene ---

def check_unreferenced_scripts(
    root: pathlib.Path,
    all_files: list[str],
    candidates: list[str],
    allow_paths: list[str],
) -> tuple[list[str], int]:
    script_cands: list[str] = []
    for rel in candidates:
        if _path_skipped(rel) or _matches_allow(rel, allow_paths):
            continue
        p = pathlib.PurePosixPath(rel)
        if not p.parts or p.parts[0] not in ("scripts", "tools"):
            continue
        if p.suffix.lower() not in (".sh", ".py", ".mjs"):
            continue
        if p.name in STANDARD_GATE_SCRIPTS or p.name == "__init__.py" or re.fullmatch(r"check-[^/]+\.sh", p.name):
            continue
        if any(part.lower() in ("tests", "test", "__tests__") for part in p.parts[1:-1]):
            continue
        if p.name.startswith("test_") or p.name.endswith(("_test.py", "_test.sh", ".test.mjs", ".spec.mjs")) or p.name == "conftest.py":
            continue
        if (root / rel).is_file() and not (root / rel).is_symlink():
            script_cands.append(rel)

    if not script_cands:
        return [], 0

    # Read all non-binary tracked/unignored files once as searchable corpus
    file_texts: dict[str, str] = {}
    for rel in all_files:
        if _path_skipped(rel):
            continue
        fp = root / rel
        if not fp.is_file() or fp.is_symlink():
            continue
        try:
            raw_b = fp.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw_b[:4096]:
            continue
        file_texts[rel] = raw_b.decode("utf-8", errors="replace")

    errors: list[str] = []
    for rel in script_cands:
        p = pathlib.PurePosixPath(rel)
        fname = p.name
        stem = p.stem
        py_imp_re = re.compile(rf"\b(?:import|from)\s+(?:[A-Za-z0-9_.]*\.)?{re.escape(stem)}\b") if p.suffix == ".py" else None
        mjs_imp_re = re.compile(rf"""['"][^'"]*/{re.escape(stem)}(?:\.mjs)?['"]""") if p.suffix == ".mjs" else None
        found = False
        for other_rel, text in file_texts.items():
            if other_rel == rel:
                continue
            if fname in text:
                found = True
                break
            if py_imp_re is not None and other_rel.endswith(".py") and py_imp_re.search(text):
                found = True
                break
            if mjs_imp_re is not None and mjs_imp_re.search(text):
                found = True
                break
        if not found:
            errors.append(
                f"{rel}: unreferenced script ('{fname}' never mentioned anywhere else in repo) -> "
                "wire into docs/CI/invariants, delete if dead, or allowlist in [dead_code].allow_paths"
            )

    return errors, len(script_cands)


def check_root(root: pathlib.Path) -> tuple[dict[str, Any], int]:
    try:
        cfg = load_contract(root)
    except ValueError as exc:
        return {
            "ok": False,
            "enabled": False,
            "mode": "unknown",
            "errors": [str(exc)],
            "warnings": [],
            "counts": {},
        }, 2

    repo_mode = str(cfg["repo_mode"])
    if repo_mode not in ("standalone", "fork"):
        return {
            "ok": False,
            "enabled": bool(cfg["enabled"]),
            "mode": repo_mode,
            "errors": [f"invalid [repo].mode={repo_mode!r} -> expected 'standalone' or 'fork'"],
            "warnings": [],
            "counts": {},
        }, 2

    all_files, in_git = discover_files(root)
    if repo_mode == "fork":
        if not in_git:
            return {
                "ok": False,
                "enabled": bool(cfg["enabled"]),
                "mode": repo_mode,
                "errors": ["mode='fork' requires a git repository"],
                "warnings": [],
                "counts": {},
            }, 2
        try:
            delta_set = fork_delta_paths(root, str(cfg["upstream_ref"]))
        except ValueError as exc:
            return {
                "ok": False,
                "enabled": bool(cfg["enabled"]),
                "mode": repo_mode,
                "errors": [str(exc)],
                "warnings": [],
                "counts": {},
            }, 2
        candidates = sorted(f for f in all_files if f in delta_set)
    else:
        candidates = all_files

    allow_paths = list(cfg["allow_paths"])
    allow_unused_deps = list(cfg["allow_unused_deps"])
    allow_test_only = list(cfg["allow_test_only"])

    sym_errs, art_errs = check_symlinks_and_artifacts(root, candidates, allow_paths)
    py_errs, py_checked = check_python_files(root, all_files, candidates, allow_paths)
    rust_errs, rust_checked = check_rust_repo(root, all_files, candidates, allow_paths, allow_unused_deps)
    ts_errs, ts_zombie_errs, ts_checked = check_ts_js_repo(
        root,
        all_files,
        candidates,
        allow_paths,
        allow_test_only,
        require_ts_unused_flags=bool(cfg["require_ts_unused_flags"]),
    )
    py_zombie_errs = check_py_test_only_zombies(root, all_files, candidates, allow_paths, allow_test_only)
    swift_zombie_errs = check_swift_test_only_zombies(root, all_files, candidates, allow_paths, allow_test_only)
    swift_fw_errs, swift_targets = check_swift_project_yml(
        root, all_files, candidates, allow_paths, allow_unused_deps
    )
    script_errs: list[str] = []
    scripts_checked = 0
    if cfg["check_scripts"]:
        script_errs, scripts_checked = check_unreferenced_scripts(root, all_files, candidates, allow_paths)

    zombie_errs = ts_zombie_errs + py_zombie_errs + swift_zombie_errs
    all_findings = (
        sym_errs
        + art_errs
        + py_errs
        + rust_errs
        + ts_errs
        + zombie_errs
        + swift_fw_errs
        + script_errs
    )

    counts = {
        "broken_symlinks": len(sym_errs),
        "dead_artifacts": len(art_errs),
        "python": len(py_errs),
        "rust": len(rust_errs),
        "ts_js": len(ts_errs),
        "test_only_zombies": len(zombie_errs),
        "swift_frameworks": len(swift_fw_errs),
        "unreferenced_scripts": len(script_errs),
        "total": len(all_findings),
        "scanned_py": py_checked,
        "scanned_rs": rust_checked,
        "scanned_ts": ts_checked,
        "scanned_swift_targets": swift_targets,
        "scanned_scripts": scripts_checked,
    }

    enabled = bool(cfg["enabled"])
    if enabled:
        report = {
            "ok": len(all_findings) == 0,
            "enabled": True,
            "mode": repo_mode,
            "root": str(root),
            "errors": all_findings,
            "warnings": [],
            "counts": counts,
        }
        return report, (1 if all_findings else 0)

    report = {
        "ok": True,
        "enabled": False,
        "mode": repo_mode,
        "root": str(root),
        "errors": [],
        "warnings": all_findings,
        "counts": counts,
    }
    return report, 0


def run_self_test() -> int:
    failures: list[str] = []
    base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    controls_run = 0

    def run_cli(p: pathlib.Path, extra_env: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        env = dict(base_env)
        if extra_env:
            env.update(extra_env)
        res = subprocess.run(
            ["bash", SCRIPT_PATH, "--root", str(p), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        try:
            return res.returncode, json.loads(res.stdout)
        except json.JSONDecodeError:
            failures.append(f"invalid JSON from CLI on {p.name}: rc={res.returncode} err={res.stderr.strip()[:160]}")
            return res.returncode, {}

    def assert_fail(p: pathlib.Path, needle: str, label: str, extra_env: dict[str, str] | None = None) -> None:
        nonlocal controls_run
        controls_run += 1
        rc, data = run_cli(p, extra_env)
        errs = " | ".join(data.get("errors", []))
        if rc != 1 or data.get("ok") is not False or needle not in errs:
            failures.append(f"NEG {label}: expected rc=1 with {needle!r}, got rc={rc} errs={errs!r}")

    def assert_pass(p: pathlib.Path, label: str, extra_env: dict[str, str] | None = None) -> None:
        nonlocal controls_run
        controls_run += 1
        rc, data = run_cli(p, extra_env)
        if rc != 0 or data.get("ok") is not True:
            failures.append(f"POS {label}: expected rc=0 ok=True, got rc={rc} errs={data.get('errors')}")

    with tempfile.TemporaryDirectory() as td:
        base = pathlib.Path(td).resolve()

        # 1. Broken symlink (neg + pos)
        d1 = base / "sym"
        d1.mkdir()
        (d1 / "real.txt").write_text("ok\n", encoding="utf-8")
        (d1 / "dead_link").symlink_to("missing_target")
        assert_fail(d1, "broken tracked symlink", "broken symlink")
        (d1 / "dead_link").unlink()
        (d1 / "good_link").symlink_to("real.txt")
        assert_pass(d1, "valid symlink")

        # 2. Dead artifacts (neg + allowlist pos)
        d2 = base / "art"
        d2.mkdir()
        (d2 / "hero_raw.png").write_bytes(b"png")
        (d2 / "old.bak").write_text("x", encoding="utf-8")
        assert_fail(d2, "hero_raw.png", "dead *_raw.png artifact")
        assert_fail(d2, "old.bak", "dead *.bak artifact")
        (d2 / ".agents").mkdir()
        (d2 / ".agents/contract.toml").write_text(
            '[dead_code]\nenabled = true\nallow_paths = ["*_raw.png", "old.bak"]\n', encoding="utf-8"
        )
        assert_pass(d2, "allowlisted artifacts")

        # 3. Python AST: unused import, unused local, dead private def (neg + pos)
        d3 = base / "py"
        d3.mkdir()
        (d3 / "app.py").write_text("import json\nimport os\n\ndef f():\n    return os.getcwd()\n", encoding="utf-8")
        assert_fail(d3, "unused Python import 'json'", "py unused import")
        (d3 / "app.py").write_text(
            "from __future__ import annotations\n"
            "import json  # noqa: F401\n"
            "from typing import TYPE_CHECKING\n"
            "if TYPE_CHECKING:\n"
            "    import pathlib\n"
            "__all__ = ['reexported']\n"
            "import os as reexported\n"
            "def f(p: 'pathlib.Path') -> str:\n"
            "    return str(p)\n",
            encoding="utf-8",
        )
        (d3 / "__init__.py").write_text("from .app import f\n", encoding="utf-8")
        assert_pass(d3, "py noqa + __all__ + TYPE_CHECKING string annotation + __init__.py")

        (d3 / "locals.py").write_text("def f():\n    dead_var = 42\n    _ok = 1\n    return 0\n", encoding="utf-8")
        assert_fail(d3, "unused local variable 'dead_var'", "py unused local var")
        (d3 / "locals.py").write_text(
            "def f():\n"
            "    captured = 42\n"
            "    _ok = 1\n"
            "    for i in range(3):\n"
            "        pass\n"
            "    return lambda: captured\n",
            encoding="utf-8",
        )
        assert_pass(d3, "py closure-captured local + _prefix + loop var")

        (d3 / "priv.py").write_text("def _never_called():\n    return _never_called()\n\ndef public():\n    return 1\n", encoding="utf-8")
        assert_fail(d3, "dead unreferenced private function '_never_called'", "py dead private fn")
        (d3 / "priv.py").write_text(
            "def __repr__():\n    return 'x'\n"
            "def _used():\n    return 1\n"
            "def public():\n    return _used()\n",
            encoding="utf-8",
        )
        assert_pass(d3, "py called private fn + dunder")

        # 4. Rust: blanket allow, unjustified allow, orphan .rs, unused Cargo dep (neg + pos)
        d4 = base / "rs"
        (d4 / "src").mkdir(parents=True)
        (d4 / "Cargo.toml").write_text(
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n[dependencies]\n'
            'used-crate = "1"\nunused-crate = "1"\n',
            encoding="utf-8",
        )
        (d4 / "src/lib.rs").write_text(
            "#![allow(dead_code)]\n"
            "use used_crate::Thing;\n"
            "#[allow(dead_code)]\n"
            "fn stale() -> Thing { todo!() }\n",
            encoding="utf-8",
        )
        (d4 / "src/orphan.rs").write_text("pub fn lost() {}\n", encoding="utf-8")
        assert_fail(d4, "blanket file-level #![allow(dead_code)]", "rust blanket allow")
        assert_fail(d4, "unjustified #[allow(dead_code)]", "rust unjustified item allow")
        assert_fail(d4, "orphan Rust source file", "rust orphan .rs")
        assert_fail(d4, "unused direct dependency 'unused-crate'", "rust unused cargo dep")

        (d4 / ".agents").mkdir()
        (d4 / ".agents/contract.toml").write_text(
            '[dead_code]\nenabled = true\nallow_unused_deps = ["unused-crate"]\n', encoding="utf-8"
        )
        (d4 / "src/lib.rs").write_text(
            "mod orphan;\n"
            "use used_crate::Thing;\n"
            "// WHY: FFI entrypoint retained for C ABI\n"
            "#[allow(dead_code)]\n"
            "fn kept() -> Thing { orphan::lost(); todo!() }\n"
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[allow(dead_code)]\n"
            "    fn helper() {}\n"
            "}\n",
            encoding="utf-8",
        )
        assert_pass(d4, "rust justified allow + cfg(test) + wired mod + allowlisted dep")

        # 5. TypeScript/JS: tsconfig flags, orphan file, test-only zombie (neg + pos)
        d5 = base / "ts"
        (d5 / "src").mkdir(parents=True)
        (d5 / "package.json").write_text('{"name": "demo"}\n', encoding="utf-8")
        (d5 / "tsconfig.json").write_text('{\n  // comment\n  "compilerOptions": { "strict": true, }\n}\n', encoding="utf-8")
        (d5 / "src/main.ts").write_text('import { ok } from "./used.js";\nconsole.log(ok);\n', encoding="utf-8")
        (d5 / "src/used.ts").write_text("export const ok = 1;\n", encoding="utf-8")
        (d5 / "src/orphan.ts").write_text("export const dead = 2;\n", encoding="utf-8")
        (d5 / "src/zombie.ts").write_text("export const z = 3;\n", encoding="utf-8")
        (d5 / "src/zombie.test.ts").write_text('import { z } from "./zombie";\nconsole.log(z);\n', encoding="utf-8")
        (d5 / "src/smoke_test.ts").write_text("console.log(1);\n", encoding="utf-8")
        assert_fail(d5, "noUnusedLocals: true", "ts missing unused flags")
        assert_fail(d5, "orphan TS/JS source file", "ts orphan file")
        assert_fail(d5, "test-only zombie source file", "ts test-only zombie")

        (d5 / "tsconfig.base.json").write_text(
            '{"compilerOptions": {"noUnusedLocals": true, "noUnusedParameters": true}}\n', encoding="utf-8"
        )
        (d5 / "tsconfig.json").write_text('{"extends": "./tsconfig.base.json"}\n', encoding="utf-8")
        (d5 / "src/orphan.ts").unlink()
        (d5 / ".agents").mkdir()
        (d5 / ".agents/contract.toml").write_text(
            '[dead_code]\nenabled = true\nallow_test_only = ["src/zombie.ts"]\n', encoding="utf-8"
        )
        assert_pass(d5, "ts extends unused flags + ESM .js->.ts + allow_test_only")

        # 6. Python & Swift test-only zombies (neg + pos)
        d6 = base / "zombies"
        (d6 / "src/pkg").mkdir(parents=True)
        (d6 / "tests").mkdir()
        (d6 / "src/pkg/__init__.py").write_text("", encoding="utf-8")
        (d6 / "src/pkg/dead_mod.py").write_text("def val():\n    return 1\n", encoding="utf-8")
        (d6 / "tests/test_dead.py").write_text("from pkg.dead_mod import val\nassert val() == 1\n", encoding="utf-8")
        assert_fail(d6, "test-only zombie Python source file", "py test-only zombie")
        (d6 / "src/pkg/main.py").write_text("from pkg.dead_mod import val\nprint(val())\n", encoding="utf-8")
        assert_pass(d6, "py prod-referenced module")

        d7 = base / "swift"
        (d7 / "Sources/App").mkdir(parents=True)
        (d7 / "Tests/AppTests").mkdir(parents=True)
        (d7 / "project.yml").write_text(
            "name: Demo\ntargets:\n"
            "  BaseCore:\n    type: framework\n    sources:\n      - Sources/BaseCore\n"
            "  FeatureCore:\n    type: framework\n    sources:\n      - Sources/FeatureCore\n"
            "    dependencies:\n      - target: BaseCore\n"
            "  DemoApp:\n    type: application\n    sources:\n      - Sources/App\n"
            "    dependencies:\n      - target: FeatureCore\n      - target: BaseCore\n"
            "      - sdk: HealthKit.framework\n      - sdk: UnusedKit.framework\n",
            encoding="utf-8",
        )
        (d7 / "Sources/App/DemoApp.swift").write_text(
            "import HealthKit\nimport FeatureCore\n@main struct DemoApp {}\n", encoding="utf-8"
        )
        (d7 / "Sources/App/InMemoryKeychainStore.swift").write_text("struct InMemoryKeychainStore {}\n", encoding="utf-8")
        (d7 / "Tests/AppTests/KeychainTests.swift").write_text("let s = InMemoryKeychainStore()\n", encoding="utf-8")
        assert_fail(d7, "links/embeds 'UnusedKit'", "swift unused framework in project.yml")
        assert_fail(d7, "test-only zombie Swift source file", "swift test-only zombie")
        (d7 / ".agents").mkdir()
        (d7 / ".agents/contract.toml").write_text(
            '[dead_code]\nenabled = true\nallow_unused_deps = ["UnusedKit"]\nallow_test_only = ["InMemoryKeychainStore.swift"]\n',
            encoding="utf-8",
        )
        assert_pass(d7, "swift allow_unused_deps + allow_test_only")

        # 7. Unreferenced scripts (neg + pos + pytest scripts/tests/ discovery exemption)
        d8 = base / "scripts_chk"
        (d8 / "scripts/tests").mkdir(parents=True)
        (d8 / "scripts/orphan-helper.sh").write_text("#!/usr/bin/env bash\necho hi\n", encoding="utf-8")
        (d8 / "scripts/tests/test_smoke.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
        (d8 / "scripts/check-docs.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (d8 / "scripts/verify.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        assert_fail(d8, "unreferenced script ('orphan-helper.sh'", "unreferenced script")
        (d8 / "README.md").write_text("Run `scripts/orphan-helper.sh`.\n", encoding="utf-8")
        assert_pass(d8, "referenced script + standard gate & scripts/tests exemptions")

        # 8. Advisory mode (enabled=false in contract.toml returns ok=True, rc=0, warnings populated)
        d9 = base / "advisory"
        (d9 / ".agents").mkdir(parents=True)
        (d9 / ".agents/contract.toml").write_text("[repo]\ntier = 2\n", encoding="utf-8")
        (d9 / "stale.bak").write_text("old\n", encoding="utf-8")
        controls_run += 1
        rc9, data9 = run_cli(d9)
        if rc9 != 0 or data9.get("ok") is not True or data9.get("enabled") is not False or len(data9.get("warnings", [])) != 1:
            failures.append(f"advisory mode mismatch: rc={rc9} data={data9}")

        # 9. mode="fork" ignores upstream dead code while catching fork-delta dead code
        d10 = base / "fork_dc"
        d10.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(d10)], check=True)
        subprocess.run(["git", "-C", str(d10), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(d10), "config", "user.name", "T"], check=True)
        (d10 / "upstream.py").write_text("import json\nX = 1\n", encoding="utf-8")
        (d10 / "upstream.bak").write_text("old\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(d10), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(d10), "commit", "-q", "--no-verify", "-m", "upstream"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(d10), "branch", "upstream-base"], check=True, capture_output=True)
        (d10 / ".agents").mkdir()
        (d10 / ".agents/contract.toml").write_text(
            '[repo]\nmode = "fork"\nupstream_ref = "upstream-base"\n[dead_code]\nenabled = true\n',
            encoding="utf-8",
        )
        assert_pass(d10, "fork ignores upstream dead code")
        (d10 / "fork_added.py").write_text("import sys\nY = 2\n", encoding="utf-8")
        assert_fail(d10, "unused Python import 'sys'", "fork catches delta unused import")

    payload = {
        "ok": len(failures) == 0,
        "enabled": True,
        "mode": "self-test",
        "controls": controls_run,
        "errors": failures,
        "warnings": [],
        "counts": {"total": len(failures)},
    }
    if JSON_MODE:
        print(json.dumps(payload))
    elif failures:
        for f in failures:
            print(f"check-dead-code: self-test error: {f}", file=sys.stderr)
        return 1
    else:
        print(f"check-dead-code: self-test ok ({controls_run} positive/negative/advisory/fork controls)")
    return 0 if not failures else 1


if SELF_TEST:
    sys.exit(run_self_test())

ROOT = pathlib.Path(os.environ["TARGET_ROOT"]).resolve()
report, rc = check_root(ROOT)

if JSON_MODE:
    print(json.dumps(report))
    sys.exit(rc)

if rc != 0:
    for err in report["errors"]:
        print(f"check-dead-code: error: {err}", file=sys.stderr)
    print(
        f"check-dead-code: failed with {len(report['errors'])} dead-code finding(s).",
        file=sys.stderr,
    )
    sys.exit(rc)

if not report["enabled"]:
    warns = report["warnings"]
    for w in warns:
        print(f"check-dead-code: advisory: {w}", file=sys.stderr)
    print(
        f"check-dead-code: advisory (enable [dead_code] in .agents/contract.toml): {len(warns)} finding(s)"
    )
    sys.exit(0)

c = report["counts"]
print(
    f"check-dead-code: ok (0 findings; scanned {c.get('scanned_py', 0)} py, "
    f"{c.get('scanned_rs', 0)} rs, {c.get('scanned_ts', 0)} ts/js, "
    f"{c.get('scanned_swift_targets', 0)} swift target(s), {c.get('scanned_scripts', 0)} script(s))"
)
PY
