#!/usr/bin/env python3
"""Executable repository invariants & negative-control self-tests for iec-mcp.

Owns: deterministic structural & security posture checks replacing prose guardrails in AGENTS.md.
Excludes: full Rust test execution (`cargo test --locked`).

Pipeline:
  discover tracked files -> run scoped checks -> JSON or human scorecard (0=ok, 1=fail, 2=usage)
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable


def run_cmd(argv: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def git_tracked_files(root: Path) -> list[str]:
    res = run_cmd(["git", "-C", str(root), "ls-files", "-coz", "--exclude-standard"])
    if res.returncode == 0:
        return sorted(p for p in res.stdout.split("\0") if p)
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and ".git" not in p.parts)


def check_script_syntax(root: Path) -> tuple[str, str]:
    errors: list[str] = []
    counts = {"sh": 0, "py": 0, "json": 0}
    for rel in git_tracked_files(root):
        p = root / rel
        if not p.is_file() or p.is_symlink() or "third_party" in Path(rel).parts:
            continue
        if rel.endswith(".sh"):
            counts["sh"] += 1
            r = run_cmd(["bash", "-n", str(p)])
            if r.returncode != 0:
                errors.append(f"{rel}: {(r.stderr or r.stdout).strip()}")
        elif rel.endswith(".py"):
            counts["py"] += 1
            try:
                ast.parse(p.read_text(encoding="utf-8", errors="replace"), filename=rel)
            except SyntaxError as exc:
                errors.append(f"{rel}:{exc.lineno}: {exc.msg}")
        elif rel.endswith(".json"):
            counts["json"] += 1
            try:
                json.loads(p.read_text(encoding="utf-8", errors="replace"))
            except json.JSONDecodeError as exc:
                errors.append(f"{rel}: {exc}")
    if errors:
        return "fail", "; ".join(errors[:5])
    return "pass", f"syntax ok ({counts['sh']} .sh, {counts['py']} .py, {counts['json']} .json)"


def check_docs(root: Path) -> tuple[str, str]:
    gate = root / "scripts" / "check-docs.sh"
    if not gate.is_file():
        return "fail", "missing scripts/check-docs.sh -> run `aos gates sync`"
    r = run_cmd(["bash", str(gate), "--root", str(root)])
    if r.returncode != 0:
        return "fail", (r.stderr or r.stdout).strip()
    return "pass", r.stdout.strip()


def check_private(root: Path) -> tuple[str, str]:
    gate = root / "scripts" / "check-private.sh"
    if not gate.is_file():
        return "fail", "missing scripts/check-private.sh -> run `aos gates sync`"
    r = run_cmd(["bash", str(gate), "--root", str(root)])
    if r.returncode != 0:
        return "fail", (r.stdout + "\n" + r.stderr).strip()
    return "pass", r.stdout.strip()


def check_dead_code(root: Path) -> tuple[str, str]:
    gate = root / "scripts" / "check-dead-code.sh"
    if not gate.is_file():
        return "fail", "missing scripts/check-dead-code.sh -> run `aos gates sync`"
    r = run_cmd(["bash", str(gate), "--root", str(root)])
    if r.returncode != 0:
        return "fail", (r.stdout + "\n" + r.stderr).strip()
    return "pass", r.stdout.strip()


def check_makefile_fail_closed(root: Path) -> tuple[str, str]:
    mk = root / "Makefile"
    if not mk.is_file():
        return "pass", "no Makefile"
    hits = [
        idx
        for idx, line in enumerate(mk.read_text(encoding="utf-8", errors="replace").splitlines(), 1)
        if re.search(r"Skipping\b", line, re.IGNORECASE) and not re.search(r"\bexit\s+[1-9]", line)
    ]
    if hits:
        return "fail", f"silent skip in Makefile line(s) {hits} -> fail closed with non-zero exit"
    return "pass", "Makefile fail-closed"


def check_iec_security_posture(root: Path) -> tuple[str, str]:
    """Verify core security & reliability invariants stay pinned in Rust source."""
    errors: list[str] = []
    auth_p = root / "src" / "auth.rs"
    client_p = root / "src" / "client.rs"
    model_p = root / "src" / "model.rs"
    egress_p = root / "src" / "egress.rs"
    for p in (auth_p, client_p, model_p, egress_p):
        if not p.is_file():
            return "fail", f"missing core source file {p.relative_to(root)}"

    auth_src = auth_p.read_text(encoding="utf-8", errors="replace")
    if re.search(r"#\[derive\([^)]*Debug[^)]*\)\]\s*pub struct (IecToken|OtpChallenge)\b", auth_src):
        errors.append("src/auth.rs must NOT derive Debug on IecToken/OtpChallenge -> implement redacted fmt::Debug")
    for required, msg in [
        ("O_NOFOLLOW", "src/auth.rs must enforce O_NOFOLLOW when reading token/challenge files"),
        ("0o600", "src/auth.rs must persist token/challenge files with mode 0o600"),
    ]:
        if required not in auth_src:
            errors.append(msg)

    client_src = client_p.read_text(encoding="utf-8", errors="replace")
    for required, msg in [
        (".no_proxy()", "src/client.rs must pin .no_proxy() on reqwest ClientBuilder"),
        ("Policy::none()", "src/client.rs must disable HTTP redirects via Policy::none()"),
        ("check_url_with_dns", "src/client.rs must run post-DNS egress checks before dialing"),
        ("remote_reading_last_invoice_date", "src/client.rs must use InvoiceSummary::remote_reading_last_invoice_date (+1d)"),
    ]:
        if required not in client_src:
            errors.append(msg)

    model_src = model_p.read_text(encoding="utf-8", errors="replace")
    if "pub fn remote_reading_last_invoice_date" not in model_src:
        errors.append("src/model.rs must define remote_reading_last_invoice_date (+1d IEC SAP fix)")

    egress_src = egress_p.read_text(encoding="utf-8", errors="replace")
    if "is_globally_routable_ip" not in egress_src:
        errors.append("src/egress.rs must verify resolved WAN IPs are globally routable")

    if errors:
        return "fail", "; ".join(errors)
    return "pass", "security & reliability posture ok (redacted Debug, O_NOFOLLOW/0600, no_proxy/no-redirect, post-DNS guard, +1d lastInvoiceDate)"


def selftest_controls(root: Path) -> tuple[str, str]:
    errors: list[str] = []
    for name in ("check-docs.sh", "check-private.sh", "check-dead-code.sh"):
        gate = root / "scripts" / name
        if gate.is_file():
            r = run_cmd(["bash", str(gate), "--self-test"])
            if r.returncode != 0:
                errors.append(f"{name} --self-test failed: {(r.stderr or r.stdout).strip()}")
    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        (p / "bad.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
        st, _ = check_script_syntax(p)
        if st != "fail":
            errors.append("check_script_syntax missed broken .py")
        (p / "Makefile").write_text("lint:\n\t@echo Skipping.\n", encoding="utf-8")
        st_mk, _ = check_makefile_fail_closed(p)
        if st_mk != "fail":
            errors.append("check_makefile_fail_closed missed silent Skipping")
        # Negative control: deriving Debug on IecToken must fail check_iec_security_posture
        (p / "src").mkdir()
        (p / "src" / "auth.rs").write_text("#[derive(Debug)]\npub struct IecToken {}\n", encoding="utf-8")
        (p / "src" / "client.rs").write_text("", encoding="utf-8")
        (p / "src" / "model.rs").write_text("", encoding="utf-8")
        (p / "src" / "egress.rs").write_text("", encoding="utf-8")
        st_sec, _ = check_iec_security_posture(p)
        if st_sec != "fail":
            errors.append("check_iec_security_posture missed derived Debug on IecToken")
    if errors:
        return "fail", "; ".join(errors)
    return "pass", "self-tests ok (docs, private, dead-code, syntax, makefile, iec-security-posture negative controls)"


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify iec-mcp executable invariants.")
    ap.add_argument("--root", default="", help="Repository root")
    ap.add_argument("--json", action="store_true", help="Emit JSON scorecard")
    ap.add_argument("--self-test", action="store_true", help="Run negative-control self-tests")
    ap.add_argument("--scope", action="append", default=[], help="Comma-separated/repeatable check IDs")
    args = ap.parse_args()

    root = Path(args.root).resolve() if args.root else Path(__file__).resolve().parent.parent
    suite: list[tuple[str, Callable[[Path], tuple[str, str]]]] = [
        ("script-syntax", check_script_syntax),
        ("check-docs", check_docs),
        ("check-private", check_private),
        ("check-dead-code", check_dead_code),
        ("makefile-fail-closed", check_makefile_fail_closed),
        ("iec-security-posture", check_iec_security_posture),
    ]
    if args.self_test:
        suite.append(("self-test:controls", selftest_controls))

    if args.scope:
        requested = [tok.strip() for raw in args.scope for tok in raw.split(",") if tok.strip()]
        if not requested:
            ap.error("--scope requires at least one non-empty check ID")
        available = {cid for cid, _ in suite}
        unknown = sorted(set(requested) - available)
        if unknown:
            ap.error(f"unknown --scope check ID(s): {', '.join(unknown)}")
        wanted = set(requested)
        suite = [item for item in suite if item[0] in wanted]

    results: list[dict[str, Any]] = []
    failed = False
    for cid, fn in suite:
        t0 = time.monotonic()
        status, detail = fn(root)
        if status == "fail":
            failed = True
        results.append({"id": cid, "status": status, "duration_ms": int((time.monotonic() - t0) * 1000), "detail": detail})

    if args.json:
        print(json.dumps({"ok": not failed, "root": str(root), "checks": results}, indent=2))
    else:
        for r in results:
            print(f"[{r['status'].upper()}] {r['id']} ({r['duration_ms']}ms): {r['detail']}")
        if failed:
            print("check-invariants: FAILED", file=sys.stderr)
        else:
            print(f"check-invariants: OK ({len(results)} checks)")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
