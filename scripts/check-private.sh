#!/usr/bin/env bash
# aos-gate-sha: c622b25b54f5
# SPDX-License-Identifier: MIT
# Canonical Agent-OS privacy, secret, and Apple signing hygiene scanner.
# Standalone (Python 3 stdlib only); reads optional `.agents/contract.toml` `[private]`
# settings (`allow_rules`, `allow_rule_files`, `extra_skip_paths`) so repos never need
# to fork this gate. Never echoes matched secret values.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: check-private.sh [--root <dir>] [--json] [--self-test] [-h|--help]

Scan tracked and unignored text files for private/sensitive patterns (RFC 1918
and link-local IPs, MAC addresses, .local hostnames, API keys, Bearer tokens,
private keys, Apple signing/Team ID leaks, committed signing certs/profiles,
un-templated rtsp:// credentials, and .private-patterns entries).
Prints only file:line [rule] (never echoes matched secret values to stdout/stderr).
Portable across Linux and macOS (Python 3 stdlib).

Flags:
  --root <dir>  Target repository root (defaults to REPO_ROOT, git root, or cwd)
  --json        Emit structured JSON report ({ok, root, files_scanned, hits})
  --self-test   Run synthetic negative & positive controls in an isolated temp dir
  -h, --help    Show this help message

Environment variables:
  REPO_ROOT=""                 Target repository root (overridden by --root)
  REPO_MODE="standalone"       "standalone" (full repo) or "fork" (delta vs UPSTREAM_REF)
  UPSTREAM_REF="upstream/main" Git ref used as merge-base when REPO_MODE=fork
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
            [ $# -ge 2 ] || { echo "check-private: error: --root requires a directory argument" >&2; exit 2; }
            CLI_ROOT="$2"
            shift 2
            ;;
        *)
            echo "check-private: error: unknown argument '$1' (try --help)" >&2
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
        echo "check-private: error: root directory does not exist: $TARGET_ROOT" >&2
        exit 2
    fi
fi

TARGET_ROOT="$TARGET_ROOT" JSON_MODE="$JSON_MODE" SELF_TEST="$SELF_TEST" SCRIPT_PATH="$0" python3 - <<'PY'
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

JSON_MODE = os.environ["JSON_MODE"] == "1"
SELF_TEST = os.environ["SELF_TEST"] == "1"
SCRIPT_PATH = os.environ["SCRIPT_PATH"]

SKIP_RE = re.compile(
    r"(?:^|/)(?:target|node_modules|out|\.build|third[-_]party)/|"
    r"(?:^|/)(?:Cargo\.lock|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|uv\.lock|Package\.resolved)$|"
    r"^\.private-patterns$|(?:^|/)(?:scripts|tools)/check-private\.sh$|^check-private\.sh$"
)

FORBIDDEN_FILENAMES_RE = re.compile(
    r"(?:^|/)(?:LocalSigning\.xcconfig|.*\.(?:mobileprovision|p12|p8|jks|keystore))$"
)

# INVARIANT: Never allow contract exemptions to disable core secret/credential leak rules.
NON_EXEMPTABLE_RULES = frozenset({
    "api-key",
    "bearer-token",
    "private-key",
    "rtsp-credentials",
    "apple-signing-identity",
    "apple-team-id",
    "signing-artifact",
})

RULES: list[tuple[str, re.Pattern[str]]] = [
    ("rfc1918-ip", re.compile(r"\b(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)\b")),
    ("link-local-ip", re.compile(r"\b169\.254\.\d+\.\d+\b")),
    ("mac-address", re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")),
    # WHY: Excludes Rust/JS/Py `.local()` calls, `self.local` fields, and `profile.local.json` filenames.
    ("mdns-local", re.compile(r"(?<![A-Za-z0-9_.])(?!self\.|this\.|cls\.)[A-Za-z0-9-]+\.local(?![A-Za-z0-9_.\(])")),
    ("api-key", re.compile(r"\b(?:AIza[0-9A-Za-z_-]{35,}|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,})\b")),
    ("bearer-token", re.compile(r"Bearer [A-Za-z0-9._-]{16,}")),
    ("private-key", re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")),
    ("apple-signing-identity", re.compile(r"Apple (?:Development|Distribution): [^\n<>]*@[^\n<>]+\([A-Z0-9]{10}\)")),
    ("apple-team-id", re.compile(r"\bDEVELOPMENT_TEAM\s*=\s*(?!YOUR_|REPLACE_|TEAM_ID|0000000000)[A-Z0-9]{10}\b")),
]
RTSP_RE = re.compile(r"rtsp://[^/\s:@]+:[^/\s@]+@")
RTSP_ALLOW_RE = re.compile(r"rtsp://[^/\s:@]+:\$\{[A-Za-z0-9_]+\}@|@(?:camera|stream|host)\.example(?:/|:|$|\"|')")
CODE_EXTS_FOR_MDNS = frozenset({
    ".rs", ".swift", ".ts", ".tsx", ".js", ".jsx", ".go", ".kt", ".java", ".c", ".cc", ".cpp", ".h", ".m", ".mm", ".py",
})
STRING_OR_COMMENT_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`|//.*$|#.*$')


def load_private_contract(root: pathlib.Path) -> tuple[set[str], dict[str, set[str]], set[str], str, str]:
    allow_rules: set[str] = set()
    allow_rule_files: dict[str, set[str]] = {}
    extra_skip: set[str] = set()
    repo_mode = os.environ.get("REPO_MODE", "standalone")
    upstream_ref = os.environ.get("UPSTREAM_REF", "upstream/main")
    cpath = root / ".agents" / "contract.toml"
    if not cpath.is_file() or tomllib is None:
        return allow_rules, allow_rule_files, extra_skip, repo_mode, upstream_ref
    try:
        data = tomllib.loads(cpath.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"check-private: error: invalid .agents/contract.toml: {exc}", file=sys.stderr)
        sys.exit(2)
    repo_sec = data.get("repo", {})
    if isinstance(repo_sec, dict):
        if "mode" in repo_sec and not os.environ.get("REPO_MODE"):
            repo_mode = str(repo_sec["mode"])
        if "upstream_ref" in repo_sec and not os.environ.get("UPSTREAM_REF"):
            upstream_ref = str(repo_sec["upstream_ref"])
    priv = data.get("private", {})
    if not isinstance(priv, dict):
        return allow_rules, allow_rule_files, extra_skip, repo_mode, upstream_ref
    for rule in priv.get("allow_rules", []):
        if isinstance(rule, str) and rule not in NON_EXEMPTABLE_RULES:
            allow_rules.add(rule)
    raw_map = priv.get("allow_rule_files", {})
    if isinstance(raw_map, dict):
        for rel, rlist in raw_map.items():
            if isinstance(rel, str) and isinstance(rlist, list):
                allow_rule_files[rel] = {r for r in rlist if isinstance(r, str) and r not in NON_EXEMPTABLE_RULES}
    for sp in priv.get("extra_skip_paths", []):
        if isinstance(sp, str):
            extra_skip.add(sp)
    return allow_rules, allow_rule_files, extra_skip, repo_mode, upstream_ref


def list_files(root: pathlib.Path, extra_skip: set[str], *, repo_mode: str = "standalone", upstream_ref: str = "upstream/main") -> list[str]:
    in_git = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
        capture_output=True, text=True, check=False,
    ).returncode == 0
    if repo_mode not in ("standalone", "fork"):
        print(f"check-private: error: invalid [repo].mode={repo_mode!r} (expected 'standalone' or 'fork')", file=sys.stderr)
        sys.exit(2)
    if repo_mode == "fork":
        if not in_git:
            print("check-private: error: mode='fork' requires a git repository", file=sys.stderr)
            sys.exit(2)
        mb = subprocess.run(
            ["git", "-C", str(root), "merge-base", upstream_ref, "HEAD"],
            capture_output=True, text=True, check=False,
        )
        if mb.returncode != 0 or not mb.stdout.strip():
            print(
                f"check-private: error: mode='fork' cannot resolve merge-base with {upstream_ref!r} "
                "(run `git fetch upstream` or set `[repo].upstream_ref`)",
                file=sys.stderr,
            )
            sys.exit(2)
        base = mb.stdout.strip()
        seen: set[str] = set()
        for cmd in (
            ["git", "-C", str(root), "diff", "--name-only", "-z", base],
            ["git", "-C", str(root), "diff", "--name-only", "--cached", "-z", base],
            ["git", "-C", str(root), "ls-files", "-z", "-o", "--exclude-standard"],
        ):
            res = subprocess.run(cmd, capture_output=True, check=True)
            for p in res.stdout.split(b"\0"):
                if p:
                    seen.add(p.decode("utf-8", errors="surrogateescape"))
        raw = sorted(seen)
    elif in_git:
        res = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z", "-co", "--exclude-standard"],
            capture_output=True, check=True,
        )
        raw = [p.decode("utf-8", errors="surrogateescape") for p in res.stdout.split(b"\0") if p]
    else:
        raw = []
        for p in root.rglob("*"):
            if ".git" in p.parts or not p.is_file():
                continue
            raw.append(str(p.relative_to(root)))
    return sorted(f for f in raw if not SKIP_RE.search(f) and f not in extra_skip)


def redact_path(path_str: str, all_rules: list[tuple[str, re.Pattern[str]]]) -> str:
    if RTSP_RE.search(path_str) or any(rx.search(path_str) for _, rx in all_rules):
        return "<redacted-path>"
    return path_str


def scan_root(root: pathlib.Path) -> tuple[dict, int]:
    allow_rules, allow_rule_files, extra_skip, repo_mode, upstream_ref = load_private_contract(root)
    extra_rules: list[tuple[str, re.Pattern[str]]] = []
    priv_file = root / ".private-patterns"
    if priv_file.is_file():
        for lineno, raw_pat in enumerate(priv_file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            pat = raw_pat.strip()
            if pat and not pat.startswith("#"):
                try:
                    extra_rules.append(("private-pattern", re.compile(pat)))
                except re.error:
                    print(f"check-private: error: invalid regex in .private-patterns:{lineno}", file=sys.stderr)
                    sys.exit(2)

    all_rules = RULES + extra_rules
    files = list_files(root, extra_skip, repo_mode=repo_mode, upstream_ref=upstream_ref)
    hits: list[dict[str, object]] = []
    files_scanned = 0

    for rel in files:
        path = root / rel
        if not path.is_file() or path.is_symlink():
            continue
        if FORBIDDEN_FILENAMES_RE.search(rel):
            hits.append({"file": redact_path(rel, all_rules), "line": 0, "rule": "signing-artifact"})
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:8192]:
            continue
        files_scanned += 1
        safe_rel = redact_path(rel, all_rules)
        file_exempt = allow_rules | allow_rule_files.get(rel, set())
        text = data.decode("utf-8", errors="replace")
        is_code_for_mdns = path.suffix.lower() in CODE_EXTS_FOR_MDNS
        for lineno, line in enumerate(text.splitlines(), 1):
            for label, rx in all_rules:
                if label in file_exempt:
                    continue
                if label == "mdns-local" and is_code_for_mdns:
                    # WHY: Struct/object field accesses like `session.local = refreshed.local` are not mDNS hosts;
                    # real `.local` hostnames in source code live inside string literals or comments.
                    if any(rx.search(m.group(0)) for m in STRING_OR_COMMENT_RE.finditer(line)):
                        hits.append({"file": safe_rel, "line": lineno, "rule": label})
                elif rx.search(line):
                    hits.append({"file": safe_rel, "line": lineno, "rule": label})
            if RTSP_RE.search(line) and not RTSP_ALLOW_RE.search(line):
                hits.append({"file": safe_rel, "line": lineno, "rule": "rtsp-credentials"})

    report = {
        "ok": len(hits) == 0,
        "root": redact_path(str(root), all_rules),
        "mode": repo_mode,
        "files_scanned": files_scanned,
        "hits": hits,
    }
    return report, (1 if hits else 0)


def run_self_test() -> int:
    # Assemble synthetic secrets dynamically so check-private.sh stays clean under any scanner.
    controls = [
        ("rfc1918-ip", "server = " + ".".join(["192", "168", "1", "42"])),
        ("mdns-local", "host = nas" + ".lo" + "cal"),
        ("private-key", "-----" + "BEGIN RSA " + "PRIVATE KEY-----"),
        ("api-key", "token = " + "AIzaSy" + "SyntheticKey1234567890123456789012345"),
        ("apple-signing-identity", "cert = Apple " + "Development: dev@" + "example.net (AB12CD34EF)"),
        ("apple-team-id", "DEVELOPMENT_" + "TEAM = AB12CD34EF"),
        ("rtsp-credentials", "url = rtsp" + "://admin:sec" + "ret@203.0.113.5/stream"),
    ]
    failures: list[dict[str, object]] = []
    with tempfile.TemporaryDirectory() as td:
        base = pathlib.Path(td).resolve()
        clean_dir = base / "clean"
        clean_dir.mkdir()
        (clean_dir / "ok.md").write_text(
            "RFC5737 192.0.2.10 host.example rtsp://user:${PASS}@camera.example/live\n"
            "DEVELOPMENT_TEAM = YOUR_TEAM_ID\n"
            "Apple Development: <email> (TEAMID)\n"
            "self.origin.local() if self.local { } /profile.local.json .env.local\n",
            encoding="utf-8",
        )
        (clean_dir / "ok.rs").write_text("fn f() { session.local = refreshed.local; }\n", encoding="utf-8")
        (clean_dir / "bin.dat").write_bytes(b"\x00\x01\x02binary")

        clean_rep, clean_rc = scan_root(clean_dir)
        if clean_rc != 0 or not clean_rep["ok"] or clean_rep["files_scanned"] != 2:
            failures.append({"file": "clean/ok.md", "line": 1, "rule": "self-test-clean-failed"})

        dirty_dir = base / "dirty"
        dirty_dir.mkdir()
        dirty_file = dirty_dir / "leaks.txt"
        dirty_file.write_text("\n".join(val for _, val in controls) + "\n", encoding="utf-8")
        (dirty_dir / "prod.p12").write_bytes(b"\x00\x01fake-cert")
        cli_res = subprocess.run(
            ["bash", SCRIPT_PATH, "--root", str(dirty_dir), "--json"],
            capture_output=True, text=True, check=False,
        )
        expected_hits = [
            {"file": "leaks.txt", "line": idx, "rule": rule}
            for idx, (rule, _) in enumerate(controls, 1)
        ] + [{"file": "prod.p12", "line": 0, "rule": "signing-artifact"}]
        try:
            cli_json = json.loads(cli_res.stdout)
        except json.JSONDecodeError:
            cli_json = {}
            failures.append({"file": "dirty/leaks.txt", "line": 0, "rule": "self-test-invalid-json"})

        if cli_res.returncode != 1 or cli_json.get("ok") is not False or cli_json.get("hits") != expected_hits:
            failures.append({"file": "dirty/leaks.txt", "line": 0, "rule": "self-test-detection-mismatch"})

        combined_out = cli_res.stdout + "\n" + cli_res.stderr
        for rule, raw_val in controls:
            token = raw_val.split()[-1]
            if token in combined_out:
                failures.append({"file": "dirty/leaks.txt", "line": 0, "rule": f"self-test-value-leaked:{rule}"})

        # Verify contract exemptions allow rfc1918-ip for private ops, NEVER api-key.
        ops_dir = base / "ops"
        (ops_dir / ".agents").mkdir(parents=True)
        (ops_dir / ".agents/contract.toml").write_text(
            '[private]\nallow_rules = ["rfc1918-ip", "api-key"]\n', encoding="utf-8"
        )
        (ops_dir / "lan.txt").write_text(
            "host = " + ".".join(["192", "168", "1", "10"]) + "\n"
            + "k = " + "AIzaSy" + "SyntheticKey1234567890123456789012345\n",
            encoding="utf-8",
        )
        ops_rep, ops_rc = scan_root(ops_dir)
        if ops_rc != 1 or ops_rep["hits"] != [{"file": "lan.txt", "line": 2, "rule": "api-key"}]:
            failures.append({"file": "ops/lan.txt", "line": 0, "rule": "self-test-non-exemptable-failed"})

        # Verify mode="fork" ignores upstream RFC1918 fixture while catching leaks in fork delta.
        fk_dir = base / "fork-priv"
        fk_dir.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(fk_dir)], check=True)
        subprocess.run(["git", "-C", str(fk_dir), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(fk_dir), "config", "user.name", "T"], check=True)
        (fk_dir / "upstream_fixture.txt").write_text("ip = " + ".".join(["192", "168", "9", "9"]) + "\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(fk_dir), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(fk_dir), "commit", "-q", "--no-verify", "-m", "upstream"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(fk_dir), "branch", "upstream-base"], check=True, capture_output=True)
        (fk_dir / ".agents").mkdir()
        (fk_dir / ".agents/contract.toml").write_text(
            '[repo]\nmode = "fork"\nupstream_ref = "upstream-base"\n', encoding="utf-8"
        )
        fk_clean, fk_clean_rc = scan_root(fk_dir)
        if fk_clean_rc != 0 or not fk_clean["ok"]:
            failures.append({"file": "fork-priv", "line": 0, "rule": "self-test-fork-clean-failed"})
        (fk_dir / "fork_leak.txt").write_text("ip = " + ".".join(["10", "0", "0", "7"]) + "\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(fk_dir), "add", "fork_leak.txt"], check=True)
        fk_bad, fk_bad_rc = scan_root(fk_dir)
        if fk_bad_rc != 1 or fk_bad["hits"] != [{"file": "fork_leak.txt", "line": 1, "rule": "rfc1918-ip"}]:
            failures.append({"file": "fork-priv/fork_leak.txt", "line": 0, "rule": "self-test-fork-delta-missed"})

        bad_pat_dir = base / "badpat"
        bad_pat_dir.mkdir()
        (bad_pat_dir / ".private-patterns").write_text("[unclosed\n", encoding="utf-8")
        bad_res = subprocess.run(
            ["bash", SCRIPT_PATH, "--root", str(bad_pat_dir), "--json"],
            capture_output=True, text=True, check=False,
        )
        if bad_res.returncode != 2 or "Traceback" in bad_res.stderr:
            failures.append({"file": ".private-patterns", "line": 1, "rule": "self-test-invalid-regex-rc"})

        report = {
            "ok": len(failures) == 0,
            "root": str(base),
            "files_scanned": 3,
            "hits": failures,
        }
        if JSON_MODE:
            print(json.dumps(report))
        elif failures:
            for f in failures:
                print(f"{f['file']}:{f['line']} [{f['rule']}]", file=sys.stderr)
            print("check-private: self-test FAILED", file=sys.stderr)
        else:
            print(f"check-private: self-test ok ({len(controls) + 1} negative controls + clean + non-exemptable + fork-delta + regex-error)")
        return 0 if not failures else 1


if SELF_TEST:
    sys.exit(run_self_test())

ROOT = pathlib.Path(os.environ["TARGET_ROOT"]).resolve()
report, rc = scan_root(ROOT)

if JSON_MODE:
    print(json.dumps(report))
    sys.exit(rc)

if rc != 0:
    for h in report["hits"]:
        print(f"{h['file']}:{h['line']} [{h['rule']}]")
    print(
        "check-private: failed -> replace private IPs/hosts/secrets/signing IDs with RFC 5737 (192.0.2.x), "
        "*.example, or ${ENV_VAR} placeholders",
        file=sys.stderr,
    )
    sys.exit(1)

print(f"check-private: ok ({report['files_scanned']} files)")
PY
