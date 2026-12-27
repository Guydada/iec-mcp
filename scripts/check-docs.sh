#!/usr/bin/env bash
# aos-gate-sha: 2b519eb19558
# SPDX-License-Identifier: MIT
# Canonical Agent-OS documentation, Markdown hygiene, and skill-discovery gate.
# Standalone (zero external dependencies beyond Python 3 stdlib); supports optional
# .agents/contract.toml with precedence: CLI flags > env vars > contract.toml > defaults.
set -euo pipefail

usage() {
    cat <<'EOF'
Usage: check-docs.sh [--root <dir>] [--json] [--self-test] [-h|--help]

Validate repository documentation hygiene, AGENTS.md line/byte budgets, CLAUDE.md
pointer parity, case-insensitive shadow doc directories (docs/, specs/, notes/),
nested README discipline, Mermaid block headers, skill YAML frontmatter, bare
root skills/ traps, and relative Markdown links across all tracked *.md files.

Flags:
  --root <dir>  Target repository root (defaults to REPO_ROOT, git root, or cwd)
  --json        Emit structured JSON report (includes Markdown inventory)
  --self-test   Run synthetic positive & negative controls in an isolated temp dir
  -h, --help    Show this help message

Environment variables (override .agents/contract.toml; empty/unset uses contract or default):
  AGENTS_MAX_LINES=120              Max allowed lines in AGENTS.md
  AGENTS_MAX_BYTES=0                Optional max bytes in AGENTS.md (0 = disabled)
  DECISIONS_MAX_BYTES=0             Optional max bytes in DECISIONS.md (0 = disabled)
  GOD_FILE_MAX_LINES=0              Optional god-file diff ratchet line cap (0 = disabled)
  FORBID_DOCS_DIR=1                 1 = ban shadow doc dirs; 0 = allow docs/
  FORBID_SHADOW_DIRS="docs specs notes"
                                    Case-insensitive root directories to ban
  ALLOW_SHADOW_DIRS=""              Space-separated shadow dirs explicitly allowed
  FORBID_ROOT_TASK_DOCS="TODO.md FOLLOWUPS.md PRD.md PROGRESS.md"
                                    Case-insensitive root task/spec files to ban
  REQUIRE_SKILLS=0                  1 = require >=1 <SKILLS_DIR>/*/SKILL.md
  SKILLS_DIR=".agents/skills"       Relative path to skills directory
  CHECK_BARE_SKILLS_DIR=1           1 = fail if bare root skills/*/SKILL.md exists when SKILLS_DIR != skills
  REQUIRE_CLAUDE_POINTER=1          1 = if CLAUDE.md exists (or is required), require exact '@AGENTS.md'
  NESTED_README_MAX_LINES=60        Max lines for nested component README.md (0 = disabled)
  CHECK_NESTED_README_HEADINGS=1    1 = ban duplicate Rejected/Decision/ADR/TODO headings in nested README.md
  CHECK_MERMAID=1                   1 = validate fenced mermaid diagram headers in Markdown
  REQUIRE_README_BANNER=0           1 = require local hero banner image in README.md header
  REQUIRE_README_BADGES=0           1 = require linked badge strip in README.md header
  README_MIN_BADGES=2               Minimum valid linked badges when REQUIRE_README_BADGES=1
  REQUIRED_ROOT_DOCS="README.md AGENTS.md"
                                    Space-separated required root files (empty = none)
  REPO_MODE="standalone"            "standalone" (full repo) or "fork" (delta vs UPSTREAM_REF)
  UPSTREAM_REF="upstream/main"      Git ref used as merge-base when REPO_MODE=fork
  REPO_ROOT=""                      Target repository root (overridden by --root)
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
            [ $# -ge 2 ] || { echo "check-docs: error: --root requires a directory argument" >&2; exit 2; }
            CLI_ROOT="$2"
            shift 2
            ;;
        *)
            echo "check-docs: error: unknown argument '$1' (try --help)" >&2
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
        echo "check-docs: error: root directory does not exist: $TARGET_ROOT" >&2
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
import urllib.parse
from html.parser import HTMLParser
from typing import Any

try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

JSON_MODE = os.environ["JSON_MODE"] == "1"
SELF_TEST = os.environ["SELF_TEST"] == "1"
SCRIPT_PATH = os.environ["SCRIPT_PATH"]

SUPPORTED_MERMAID_HEADERS = (
    "flowchart ",
    "graph ",
    "sequenceDiagram",
    "stateDiagram-v2",
    "stateDiagram",
    "classDiagram",
    "erDiagram",
    "xychart-beta",
)

FORBIDDEN_NESTED_HEADING_RE = re.compile(
    r"^#{1,6}\s+(?:rejected\b|do not reintroduce\b|decision log\b|decisions\b|adrs?\b|todos?\b|follow-?ups?\b|roadmap\b)",
    re.IGNORECASE | re.MULTILINE,
)

GOD_FILE_EXTS = frozenset({".rs", ".swift", ".py", ".ts", ".tsx", ".js", ".mjs", ".go", ".zig"})
GOD_FILE_SKIP_PARTS = frozenset({"third_party", "vendor", "node_modules", "target", ".build", ".venv", "dist", "out"})

DEFAULTS: dict[str, Any] = {
    "repo_mode": "standalone",
    "upstream_ref": "upstream/main",
    "agents_max_lines": 120,
    "agents_max_bytes": 0,
    "decisions_max_bytes": 0,
    "god_file_max_lines": 0,
    "forbid_docs_dir": True,
    "forbid_shadow_dirs": ["docs", "specs", "notes"],
    "allow_shadow_dirs": [],
    "forbid_root_task_docs": ["TODO.md", "FOLLOWUPS.md", "PRD.md", "PROGRESS.md"],
    "require_skills": False,
    "skills_dir": ".agents/skills",
    "check_bare_skills_dir": True,
    "require_claude_pointer": True,
    "nested_readme_max_lines": 60,
    "check_nested_readme_headings": True,
    "check_mermaid": True,
    "require_readme_banner": False,
    "require_readme_badges": False,
    "readme_min_badges": 2,
    "required_root_docs": ["README.md", "AGENTS.md"],
    "allow_nested_readme_paths": [],
}


def load_contract(root: pathlib.Path) -> dict[str, Any]:
    cfg = {k: (list(v) if isinstance(v, list) else v) for k, v in DEFAULTS.items()}
    contract_path = root / ".agents" / "contract.toml"
    if contract_path.is_file() and tomllib is not None:
        try:
            data = tomllib.loads(contract_path.read_text(encoding="utf-8"))
        except Exception as exc:
            raise ValueError(f".agents/contract.toml parse error: {exc}") from exc
        repo_cfg = data.get("repo", {})
        if isinstance(repo_cfg, dict):
            if "mode" in repo_cfg:
                cfg["repo_mode"] = str(repo_cfg["mode"])
            if "upstream_ref" in repo_cfg:
                cfg["upstream_ref"] = str(repo_cfg["upstream_ref"])
        docs_cfg = data.get("docs", {})
        if isinstance(docs_cfg, dict):
            for key in cfg:
                if key in docs_cfg:
                    cfg[key] = docs_cfg[key]
        skills_cfg = data.get("skills", {})
        if isinstance(skills_cfg, dict):
            if "dir" in skills_cfg:
                cfg["skills_dir"] = skills_cfg["dir"]
            if "require" in skills_cfg:
                cfg["require_skills"] = bool(skills_cfg["require"])
            if "check_bare_skills_dir" in skills_cfg:
                cfg["check_bare_skills_dir"] = bool(skills_cfg["check_bare_skills_dir"])
        gates_cfg = data.get("gates", {})
        if isinstance(gates_cfg, dict):
            if "god_file_max_lines" in gates_cfg:
                cfg["god_file_max_lines"] = int(gates_cfg["god_file_max_lines"])

    # Env overrides win over contract.toml (strict CLI > env > repo-config > defaults).
    if os.environ.get("REPO_MODE"):
        cfg["repo_mode"] = os.environ["REPO_MODE"]
    if os.environ.get("UPSTREAM_REF"):
        cfg["upstream_ref"] = os.environ["UPSTREAM_REF"]
    def env_int(name: str, key: str) -> None:
        if name in os.environ and os.environ[name] != "":
            cfg[key] = int(os.environ[name])

    def env_bool(name: str, key: str) -> None:
        if name in os.environ and os.environ[name] != "":
            cfg[key] = os.environ[name] == "1"

    def env_list(name: str, key: str) -> None:
        if name in os.environ:
            cfg[key] = [x for x in os.environ[name].split() if x]

    env_int("AGENTS_MAX_LINES", "agents_max_lines")
    env_int("AGENTS_MAX_BYTES", "agents_max_bytes")
    env_int("DECISIONS_MAX_BYTES", "decisions_max_bytes")
    env_int("GOD_FILE_MAX_LINES", "god_file_max_lines")
    env_bool("FORBID_DOCS_DIR", "forbid_docs_dir")
    env_list("FORBID_SHADOW_DIRS", "forbid_shadow_dirs")
    env_list("ALLOW_SHADOW_DIRS", "allow_shadow_dirs")
    env_list("FORBID_ROOT_TASK_DOCS", "forbid_root_task_docs")
    env_bool("REQUIRE_SKILLS", "require_skills")
    if os.environ.get("SKILLS_DIR"):
        cfg["skills_dir"] = os.environ["SKILLS_DIR"]
    env_bool("CHECK_BARE_SKILLS_DIR", "check_bare_skills_dir")
    env_bool("REQUIRE_CLAUDE_POINTER", "require_claude_pointer")
    env_int("NESTED_README_MAX_LINES", "nested_readme_max_lines")
    env_bool("CHECK_NESTED_README_HEADINGS", "check_nested_readme_headings")
    env_bool("CHECK_MERMAID", "check_mermaid")
    env_bool("REQUIRE_README_BANNER", "require_readme_banner")
    env_bool("REQUIRE_README_BADGES", "require_readme_badges")
    env_int("README_MIN_BADGES", "readme_min_badges")
    env_list("REQUIRED_ROOT_DOCS", "required_root_docs")
    return cfg


def discover_markdown_files(root: pathlib.Path, skill_files: list[pathlib.Path]) -> list[pathlib.Path]:
    md_set: set[pathlib.Path] = set(skill_files)
    git_res = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-coz", "--exclude-standard", "--", "*.md"],
        capture_output=True,
        check=False,
    )
    skip_dirs = {".git", "target", "node_modules", "third_party", "out", ".build", ".venv"}
    if git_res.returncode == 0:
        for raw_rel in git_res.stdout.split(b"\x00"):
            if raw_rel:
                rel_str = raw_rel.decode("utf-8", errors="replace")
                p = root / rel_str
                if p.is_file() and not any(part in skip_dirs for part in pathlib.Path(rel_str).parts):
                    md_set.add(p)
    else:
        for p in root.rglob("*.md"):
            if not any(part in skip_dirs for part in p.relative_to(root).parts):
                md_set.add(p)
    return sorted(md_set)


def classify_markdown(root: pathlib.Path, md_files: list[pathlib.Path], skills_dir_rel: str) -> dict[str, list[str]]:
    buckets: dict[str, list[str]] = {
        "root": [],
        "skills": [],
        "skill_references": [],
        "nested_readmes": [],
        "contracts_fixtures": [],
        "other_md": [],
    }
    skills_prefix = skills_dir_rel.strip("/") + "/"
    contract_roots = {"qa", "fixtures", "examples", "packaging", "third_party"}
    for p in md_files:
        rel = p.relative_to(root).as_posix()
        parts = pathlib.Path(rel).parts
        if len(parts) == 1:
            buckets["root"].append(rel)
        elif rel.startswith(skills_prefix) or (len(parts) >= 3 and "skills" in parts[:-1]):
            if parts[-1] == "SKILL.md":
                buckets["skills"].append(rel)
            else:
                buckets["skill_references"].append(rel)
        elif parts[0] in contract_roots or "fixtures" in parts[:-1] or "stories" in parts[:-1]:
            buckets["contracts_fixtures"].append(rel)
        elif parts[-1].lower() == "readme.md":
            buckets["nested_readmes"].append(rel)
        else:
            buckets["other_md"].append(rel)
    return buckets


def _is_git_ignored(root: pathlib.Path, rel_path: str) -> bool:
    if not (root / ".git").exists():
        return False
    res = subprocess.run(
        ["git", "-C", str(root), "check-ignore", "-q", rel_path],
        capture_output=True,
        check=False,
    )
    return res.returncode == 0


def _parse_numstat_z(raw: bytes) -> list[tuple[int, int, str, str]]:
    tokens = raw.split(b"\x00")
    entries: list[tuple[int, int, str, str]] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if not tok:
            i += 1
            continue
        parts = tok.decode("utf-8", errors="replace").split("\t", 2)
        if len(parts) < 3:
            i += 1
            continue
        add_s, del_s, path_s = parts
        if path_s == "":
            if i + 2 < len(tokens):
                old_p = tokens[i + 1].decode("utf-8", errors="replace")
                new_p = tokens[i + 2].decode("utf-8", errors="replace")
                i += 3
            else:
                break
        else:
            old_p = path_s
            new_p = path_s
            i += 1
        if add_s == "-" or del_s == "-":
            continue
        try:
            entries.append((int(add_s), int(del_s), old_p, new_p))
        except ValueError:
            continue
    return entries


def _git_blob_lines(root: pathlib.Path, rev: str, rel_path: str) -> int:
    spec = f":{rel_path}" if rev == "" else f"{rev}:{rel_path}"
    res = subprocess.run(["git", "-C", str(root), "show", spec], capture_output=True, check=False)
    if res.returncode != 0:
        return 0
    return len(res.stdout.splitlines())


def check_god_file_ratchet(
    root: pathlib.Path,
    max_lines: int,
    *,
    only_files: set[str] | None = None,
) -> list[str]:
    if max_lines <= 0:
        return []
    if subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        check=False,
    ).returncode != 0:
        return []
    if subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        check=False,
    ).returncode != 0:
        return []

    staged_res = subprocess.run(
        ["git", "-C", str(root), "diff", "--cached", "-M", "--numstat", "-z", "HEAD"],
        capture_output=True,
        check=False,
    )
    wt_res = subprocess.run(
        ["git", "-C", str(root), "diff", "-M", "--numstat", "-z", "HEAD"],
        capture_output=True,
        check=False,
    )
    staged_entries = _parse_numstat_z(staged_res.stdout) if (staged_res.returncode == 0 and staged_res.stdout) else []
    wt_entries = _parse_numstat_z(wt_res.stdout) if (wt_res.returncode == 0 and wt_res.stdout) else []

    batches: list[tuple[str, str, str | None, list[tuple[int, int, str, str]]]] = []
    if staged_entries or wt_entries:
        if staged_entries:
            batches.append(("staged", "HEAD", "", staged_entries))
        if wt_entries:
            batches.append(("working-tree", "HEAD", None, wt_entries))
    else:
        if subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "HEAD~1"],
            capture_output=True,
            check=False,
        ).returncode != 0:
            return []
        commit_res = subprocess.run(
            ["git", "-C", str(root), "diff", "-M", "--numstat", "-z", "HEAD~1..HEAD"],
            capture_output=True,
            check=False,
        )
        if commit_res.returncode != 0 or not commit_res.stdout:
            return []
        batches.append(("HEAD~1..HEAD", "HEAD~1", "HEAD", _parse_numstat_z(commit_res.stdout)))

    violations: list[str] = []
    reported_paths: set[str] = set()
    for scope, base_rev, cur_rev, entries in batches:
        for added, deleted, old_path, new_path in entries:
            if new_path in reported_paths or added <= deleted:
                continue
            if only_files is not None and new_path not in only_files:
                continue
            p = pathlib.PurePosixPath(new_path)
            if p.suffix.lower() not in GOD_FILE_EXTS:
                continue
            if any(part in GOD_FILE_SKIP_PARTS for part in p.parts):
                continue
            base_lines = _git_blob_lines(root, base_rev, old_path)
            if cur_rev is None:
                full = root / new_path
                cur_lines = len(full.read_bytes().splitlines()) if full.is_file() else 0
            else:
                cur_lines = _git_blob_lines(root, cur_rev, new_path)
            if base_lines > max_lines or cur_lines > max_lines:
                reported_paths.add(new_path)
                violations.append(
                    f"{new_path}: god-file diff ratchet ({scope}): {base_lines}L -> {cur_lines}L "
                    f"(+{added}/-{deleted}, max {max_lines}L) -> extract a deep module via codebase-deepen before adding lines"
                )
    return violations


def fork_delta_paths(root: pathlib.Path, upstream_ref: str) -> set[str]:
    """Return paths added or modified relative to merge-base(upstream_ref, HEAD), including staged & untracked."""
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


def check_root(root: pathlib.Path) -> tuple[dict[str, Any], int]:
    errors: list[str] = []
    try:
        cfg = load_contract(root)
    except ValueError as exc:
        return {"ok": False, "root": str(root), "errors": [str(exc)]}, 2

    repo_mode = str(cfg["repo_mode"])
    if repo_mode not in ("standalone", "fork"):
        return {
            "ok": False,
            "root": str(root),
            "errors": [f"invalid [repo].mode={repo_mode!r} -> expected 'standalone' or 'fork'"],
        }, 2
    is_fork = repo_mode == "fork"
    delta_files: set[str] | None = None
    if is_fork:
        try:
            delta_files = fork_delta_paths(root, str(cfg["upstream_ref"]))
        except ValueError as exc:
            return {"ok": False, "root": str(root), "errors": [str(exc)]}, 2

    # INVARIANT: Match root directory & file bans case-insensitively on actual directory entries
    # so macOS APFS and Linux ext4 enforce identical rules (e.g., Docs/ == docs/).
    root_entries = list(root.iterdir())
    allow_shadow = {x.lower() for x in cfg["allow_shadow_dirs"]}
    if not cfg["forbid_docs_dir"]:
        allow_shadow.add("docs")
    forbid_shadow = {x.lower() for x in cfg["forbid_shadow_dirs"]} - allow_shadow
    forbid_tasks = {x.lower() for x in cfg["forbid_root_task_docs"]}

    if is_fork and delta_files is not None:
        # WHY: Live-synced forks leave upstream's legacy docs/ untouched (zero merge conflicts),
        # while forbidding the fork's own delta from adding new files in shadow doc/task paths.
        for rel_s in sorted(delta_files):
            parts = pathlib.Path(rel_s).parts
            if not parts or not (root / rel_s).is_file():
                continue
            if len(parts) > 1 and parts[0].lower() in forbid_shadow:
                errors.append(
                    f"{rel_s}: fork delta adds/edits file in forbidden shadow dir {parts[0]}/ -> "
                    "keep fork notes in .agents/rules/, .agents/DECISIONS.md, or .agents/skills/"
                )
            elif len(parts) == 1 and parts[0].lower() in forbid_tasks:
                errors.append(
                    f"{rel_s}: fork delta adds forbidden root task/spec file -> track tasks in GitHub Issues"
                )
            elif "notes" in forbid_shadow:
                for idx, part in enumerate(parts[:-1]):
                    if part.lower() == "notes" and "third_party" not in parts[:idx]:
                        errors.append(
                            f"{rel_s}: fork delta adds file in forbidden nested notes/ dir -> "
                            "move facts to code/skill references/ and decisions to .agents/DECISIONS.md"
                        )
                        break
        # If the fork itself owns CLAUDE.md (created/edited in delta), keep pointer discipline.
        claude_path = root / "CLAUDE.md"
        if "CLAUDE.md" in delta_files and cfg["require_claude_pointer"] and (claude_path.exists() or claude_path.is_symlink()):
            if claude_path.is_symlink():
                errors.append(
                    "CLAUDE.md is a symlink -> replace with a regular file containing '@AGENTS.md' for clean cross-harness loading"
                )
            elif claude_path.is_file() and claude_path.read_text(encoding="utf-8", errors="replace").strip() != "@AGENTS.md":
                errors.append(
                    "CLAUDE.md must contain only '@AGENTS.md' -> keep all rules in AGENTS.md"
                )
    else:
        for entry in sorted(root_entries, key=lambda p: p.name.lower()):
            if entry.is_dir() and entry.name.lower() in forbid_shadow:
                errors.append(
                    f"forbidden shadow doc directory exists: {entry.name}/ -> migrate direction to root docs, "
                    "procedures to .agents/skills/*/SKILL.md, and facts to code or skill references/ "
                    "(or allowlist explicitly via ALLOW_SHADOW_DIRS / .agents/contract.toml)"
                )

        for entry in sorted(root_entries, key=lambda p: p.name.lower()):
            if entry.is_file() and entry.name.lower() in forbid_tasks:
                errors.append(
                    f"forbidden root task/spec file exists: {entry.name} -> track tasks in GitHub Issues "
                    "and technical details in code/DECISIONS.md"
                )

        # Also catch nested notes/ shadow directories inside active source trees (e.g., stack/*/notes/).
        if "notes" in forbid_shadow:
            git_files = subprocess.run(
                ["git", "-C", str(root), "ls-files", "-coz", "--exclude-standard"],
                capture_output=True,
                check=False,
            )
            seen_notes: set[str] = set()
            raw_paths = (
                [r.decode("utf-8", errors="replace") for r in git_files.stdout.split(b"\x00") if r]
                if git_files.returncode == 0
                else [str(p.relative_to(root)) for p in root.rglob("*") if p.is_file() and ".git" not in p.parts]
            )
            for rel_s in raw_paths:
                parts = pathlib.Path(rel_s).parts
                for idx, part in enumerate(parts[:-1]):
                    if part.lower() == "notes" and "third_party" not in parts[:idx]:
                        notes_dir = "/".join(parts[: idx + 1])
                        if notes_dir not in seen_notes:
                            seen_notes.add(notes_dir)
                            errors.append(
                                f"forbidden shadow notes directory exists: {notes_dir}/ -> move empirical facts "
                                "to code/skill references/ and decisions to root DECISIONS.md"
                            )

        for name in cfg["required_root_docs"]:
            if not (root / name).is_file():
                errors.append(
                    f"missing required root doc: {name} -> create {name} or adjust REQUIRED_ROOT_DOCS"
                )

        claude_path = root / "CLAUDE.md"
        if cfg["require_claude_pointer"] and (claude_path.exists() or claude_path.is_symlink()):
            if claude_path.is_symlink():
                errors.append(
                    "CLAUDE.md is a symlink -> replace with a regular file containing '@AGENTS.md' for clean cross-harness loading"
                )
            elif claude_path.is_file():
                if claude_path.read_text(encoding="utf-8", errors="replace").strip() != "@AGENTS.md":
                    errors.append(
                        "CLAUDE.md must contain only '@AGENTS.md' -> keep all rules in AGENTS.md"
                    )

    agents_path = root / "AGENTS.md"
    agents_lines = 0
    agents_bytes = 0
    if not is_fork and agents_path.is_file():
        agents_raw = agents_path.read_bytes()
        agents_bytes = len(agents_raw)
        agents_lines = len(agents_raw.decode("utf-8", errors="replace").splitlines())
        if agents_lines > int(cfg["agents_max_lines"]):
            errors.append(
                f"AGENTS.md exceeds line budget: {agents_lines} > {cfg['agents_max_lines']} lines -> "
                "move workflows to .agents/skills/*/SKILL.md and technical specs to code"
            )
        if int(cfg["agents_max_bytes"]) > 0 and agents_bytes > int(cfg["agents_max_bytes"]):
            errors.append(
                f"AGENTS.md exceeds byte budget: {agents_bytes} > {cfg['agents_max_bytes']} bytes -> "
                "compress always-loaded prose and move procedures to skills"
            )
    elif is_fork and delta_files is not None:
        # Enforce the same lean line/byte budget on fork-owned rule files (AGENTS.md if fork-added,
        # AGENTS.override.md, .agents/rules/*.md, .claude/rules/*.md).
        overlay_paths: list[pathlib.Path] = []
        for candidate in ("AGENTS.md", "AGENTS.override.md"):
            if candidate in delta_files and (root / candidate).is_file():
                overlay_paths.append(root / candidate)
        for rules_sub in (".agents/rules", ".claude/rules"):
            rdir = root / rules_sub
            if rdir.is_dir():
                for rp in sorted(rdir.glob("*.md")):
                    if rp.relative_to(root).as_posix() in delta_files and rp.is_file():
                        overlay_paths.append(rp)
        for rp in overlay_paths:
            raw_b = rp.read_bytes()
            r_lines = len(raw_b.decode("utf-8", errors="replace").splitlines())
            agents_lines += r_lines
            agents_bytes += len(raw_b)
            if r_lines > int(cfg["agents_max_lines"]):
                errors.append(
                    f"{rp.relative_to(root)}: fork rule exceeds line budget ({r_lines} > {cfg['agents_max_lines']}L)"
                )
            if int(cfg["agents_max_bytes"]) > 0 and len(raw_b) > int(cfg["agents_max_bytes"]):
                errors.append(
                    f"{rp.relative_to(root)}: fork rule exceeds byte budget ({len(raw_b)} > {cfg['agents_max_bytes']}B)"
                )

    decisions_bytes = 0
    decisions_max_bytes = int(cfg["decisions_max_bytes"])
    if not is_fork:
        decisions_path = root / "DECISIONS.md"
        if decisions_path.is_file():
            decisions_bytes = len(decisions_path.read_bytes())
            if decisions_max_bytes > 0 and decisions_bytes > decisions_max_bytes:
                errors.append(
                    f"DECISIONS.md exceeds byte budget: {decisions_bytes} > {decisions_max_bytes} bytes -> "
                    "archive older superseded entries to DECISIONS-ARCHIVE.md so active DECISIONS.md stays lean"
                )
    elif delta_files is not None and decisions_max_bytes > 0:
        for cand in (".agents/DECISIONS.md", "DECISIONS.md"):
            if cand in delta_files and (root / cand).is_file():
                d_bytes = len((root / cand).read_bytes())
                decisions_bytes += d_bytes
                if d_bytes > decisions_max_bytes:
                    errors.append(
                        f"{cand} exceeds byte budget: {d_bytes} > {decisions_max_bytes} bytes -> "
                        "archive older superseded entries to DECISIONS-ARCHIVE.md"
                    )

    god_file_max_lines = int(cfg["god_file_max_lines"])
    if god_file_max_lines > 0:
        errors.extend(check_god_file_ratchet(root, god_file_max_lines, only_files=delta_files))

    skills_dir_rel = str(cfg["skills_dir"])
    skills_dir = root / skills_dir_rel
    skill_files = sorted(
        p for p in skills_dir.glob("*/SKILL.md")
        if not (p.parent.is_symlink() and _is_git_ignored(root, p.parent.relative_to(root).as_posix()))
    ) if skills_dir.is_dir() else []
    if is_fork and delta_files is not None:
        skill_files = [p for p in skill_files if p.relative_to(root).as_posix() in delta_files]
    if cfg["require_skills"] and not skill_files:
        errors.append(
            f"no skills found under {skills_dir_rel}/*/SKILL.md -> add a skill or set REQUIRE_SKILLS=0"
        )

    # Catch invisible bare root skills/ directories on non-agent-os repos (AGY & Codex auto-discover .agents/skills/).
    if cfg["check_bare_skills_dir"] and skills_dir_rel.strip("/") != "skills":
        bare_skills = root / "skills"
        if bare_skills.is_dir() and not bare_skills.is_symlink():
            bare_found = sorted(bare_skills.glob("*/SKILL.md"))
            if is_fork and delta_files is not None:
                bare_found = [p for p in bare_found if p.relative_to(root).as_posix() in delta_files]
            if bare_found:
                errors.append(
                    f"bare root skills/ has {len(bare_found)} SKILL.md file(s) invisible to AGY/Codex discovery -> "
                    f"move skills into {skills_dir_rel}/ (or set SKILLS_DIR=skills for global skill repos)"
                )

    for skill_path in skill_files:
        rel = skill_path.relative_to(root)
        folder_name = skill_path.parent.name
        lines = skill_path.read_text(encoding="utf-8", errors="replace").splitlines()
        if not lines or lines[0].strip() != "---":
            errors.append(f"{rel}: missing YAML frontmatter opening '---'")
            continue
        end_idx = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
        if end_idx is None:
            errors.append(f"{rel}: unclosed YAML frontmatter '---'")
            continue
        fm_lines = lines[1:end_idx]
        fm_text = "\n".join(fm_lines)
        name_match = re.search(r"^name:\s*(.+)$", fm_text, re.MULTILINE)
        if not name_match or not name_match.group(1).strip():
            errors.append(f"{rel}: YAML frontmatter missing non-empty 'name:'")
        else:
            skill_name = name_match.group(1).strip().strip("\"'")
            if not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", skill_name):
                errors.append(f"{rel}: 'name: {skill_name}' must be lowercase hyphenated")
            if skill_name != folder_name:
                errors.append(f"{rel}: 'name: {skill_name}' does not match folder '{folder_name}'")

        desc_idx = next(
            (i for i, ln in enumerate(fm_lines) if re.match(r"^description:\s*", ln)),
            None,
        )
        if desc_idx is None:
            errors.append(f"{rel}: YAML frontmatter missing 'description:'")
        else:
            inline_val = re.sub(r"^description:\s*", "", fm_lines[desc_idx]).strip()
            if inline_val in ("", ">", ">-", "|", "|-"):
                has_block = False
                for ln in fm_lines[desc_idx + 1 :]:
                    if ln and not ln.startswith((" ", "\t")):
                        break
                    if ln.strip():
                        has_block = True
                        break
                if not has_block:
                    errors.append(f"{rel}: YAML frontmatter 'description:' is empty")

    md_files = discover_markdown_files(root, skill_files)
    if is_fork and delta_files is not None:
        md_files = [p for p in md_files if p.relative_to(root).as_posix() in delta_files]
    inventory = classify_markdown(root, md_files, skills_dir_rel)

    # Nested README discipline: welcome for human navigation, but thin & free of duplicated decisions/TODOs.
    max_nested = int(cfg["nested_readme_max_lines"])
    allowed_nested = set(cfg.get("allow_nested_readme_paths", []))
    for rel_str in inventory["nested_readmes"]:
        if rel_str in allowed_nested:
            continue
        p = root / rel_str
        text = p.read_text(encoding="utf-8", errors="replace")
        line_count = len(text.splitlines())
        if max_nested > 0 and line_count > max_nested:
            errors.append(
                f"{rel_str}: nested README exceeds {max_nested}L ({line_count}L) -> keep component READMEs "
                "as thin navigation pointers; move code specs to code, decisions to DECISIONS.md, and runbooks to .agents/skills/"
            )
        if cfg["check_nested_readme_headings"]:
            stripped_for_h = re.sub(r"```.*?```|~~~.*?~~~", "", text, flags=re.DOTALL)
            for m in FORBIDDEN_NESTED_HEADING_RE.finditer(stripped_for_h):
                heading = m.group(0).strip()
                errors.append(
                    f"{rel_str}: forbidden duplicated section {heading!r} -> move decisions/rejections "
                    "to root DECISIONS.md and tasks/roadmap to GitHub Issues"
                )

    broken_links = 0
    fenced_re = re.compile(r"```.*?```|~~~.*?~~~", re.DOTALL)
    mermaid_re = re.compile(r"```mermaid\s*\n(.*?)```", re.DOTALL)
    inline_code_re = re.compile(r"`[^`\n]+`")
    link_re = re.compile(r"(?<!!)\[[^\]]*\]\(([^)]+)\)")
    scheme_re = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
    slug_cache: dict[pathlib.Path, set[str]] = {}

    def get_slugs(target_md: pathlib.Path) -> set[str]:
        if target_md not in slug_cache:
            txt = fenced_re.sub("", target_md.read_text(encoding="utf-8", errors="replace"))
            slugs: set[str] = set()
            counts: dict[str, int] = {}
            for hm in re.finditer(r"^#{1,6}\s+(.+?)\s*#*$", txt, re.MULTILINE):
                h = re.sub(r"`([^`]+)`", r"\1", hm.group(1))
                h = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", h)
                h = re.sub(r"<[^>]+>", "", h)
                slug = re.sub(r"[^\w\s-]", "", h.lower(), flags=re.UNICODE).strip()
                slug = re.sub(r"\s+", "-", slug)
                if not slug:
                    continue
                idx = counts.get(slug, 0)
                counts[slug] = idx + 1
                slugs.add(slug if idx == 0 else f"{slug}-{idx}")
            for am in re.finditer(r"""(?:id|name)=["']([^"']+)["']""", txt):
                slugs.add(am.group(1).lower())
            slug_cache[target_md] = slugs
        return slug_cache[target_md]

    for md_path in md_files:
        rel = md_path.relative_to(root)
        raw = md_path.read_text(encoding="utf-8", errors="replace")
        if cfg["check_mermaid"]:
            for mm in mermaid_re.finditer(raw):
                body_lines = [
                    ln.strip()
                    for ln in mm.group(1).splitlines()
                    if ln.strip() and not ln.strip().startswith("%%")
                ]
                if not body_lines or not any(body_lines[0].startswith(h) for h in SUPPORTED_MERMAID_HEADERS):
                    first = body_lines[0] if body_lines else "<empty>"
                    errors.append(
                        f"{rel}: unsupported or empty mermaid diagram header {first!r} -> "
                        "use flowchart/graph/sequenceDiagram/stateDiagram-v2/classDiagram/erDiagram/xychart-beta"
                    )

        stripped = inline_code_re.sub("", fenced_re.sub("", raw))
        for match in link_re.finditer(stripped):
            target = match.group(1).strip()
            if not target:
                continue
            if target.startswith("<") and target.endswith(">"):
                target = target[1:-1].strip()
            else:
                target = target.split()[0]
            if target.startswith("/") or scheme_re.match(target):
                continue
            if "#" in target:
                target_path, anchor = target.split("#", 1)
            else:
                target_path, anchor = target, ""
            resolved = md_path.resolve() if not target_path else (md_path.parent / target_path).resolve()
            if not resolved.exists():
                errors.append(
                    f"{rel}: broken relative link -> {target} "
                    "(fix target path or remove dead link)"
                )
                broken_links += 1
                continue
            if anchor and resolved.is_file() and resolved.suffix.lower() == ".md":
                if anchor.lower() not in get_slugs(resolved):
                    errors.append(
                        f"{rel}: broken markdown anchor -> {target} "
                        "(heading slug not found in target file)"
                    )
                    broken_links += 1

    readme_badges_count = 0
    readme_banner_found = False
    should_check_readme_visuals = (cfg["require_readme_banner"] or cfg["require_readme_badges"]) and (
        not is_fork or (delta_files is not None and "README.md" in delta_files)
    )
    if should_check_readme_visuals:
        readme_path = root / "README.md"
        if not readme_path.is_file():
            if "README.md" not in cfg["required_root_docs"]:
                errors.append("README.md: missing root README.md required for banner/badge validation")
        else:
            readme_raw = readme_path.read_text(encoding="utf-8", errors="replace")
            readme_no_code = fenced_re.sub("", readme_raw)
            readme_clean = re.sub(r"<!--.*?-->", "", readme_no_code, flags=re.DOTALL)
            h2_match = re.search(r"^##\s+", readme_clean, re.MULTILINE)
            hero_text = readme_clean[: h2_match.start()] if h2_match else readme_clean

            def _clean_md_target(raw_t: str) -> str:
                t = raw_t.strip()
                if t.startswith("<") and t.endswith(">"):
                    return t[1:-1].strip()
                return t.split()[0] if t else ""

            hero_images: list[dict[str, Any]] = []
            picture_sources: list[str] = []

            md_linked_img_re = re.compile(r"\[!\[([^\]]*)\]\(([^)]+)\)\]\(([^)]+)\)")
            md_img_re = re.compile(r"!\[([^\]]*)\]\(([^)]+)\)")

            def _record_md_linked(m: re.Match[str]) -> str:
                hero_images.append({
                    "alt": m.group(1).strip(),
                    "src": _clean_md_target(m.group(2)),
                    "href": _clean_md_target(m.group(3)),
                })
                return " "

            hero_without_linked = md_linked_img_re.sub(_record_md_linked, hero_text)
            for m in md_img_re.finditer(hero_without_linked):
                hero_images.append({
                    "alt": m.group(1).strip(),
                    "src": _clean_md_target(m.group(2)),
                    "href": None,
                })

            class _HeroHTMLParser(HTMLParser):
                def __init__(self) -> None:
                    super().__init__()
                    self.href_stack: list[str | None] = []

                def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
                    t = tag.lower()
                    amap = {k.lower(): (v or "").strip() for k, v in attrs}
                    if t == "a":
                        self.href_stack.append(amap.get("href"))
                    elif t == "img":
                        src = amap.get("src", "")
                        if src:
                            href = next((h for h in reversed(self.href_stack) if h is not None), None)
                            hero_images.append({"alt": amap.get("alt", ""), "src": src, "href": href})
                    elif t == "source":
                        srcset = amap.get("srcset", "")
                        if srcset:
                            for entry in srcset.split(","):
                                cand = entry.strip().split()[0] if entry.strip() else ""
                                if cand:
                                    picture_sources.append(cand)

                def handle_endtag(self, tag: str) -> None:
                    if tag.lower() == "a" and self.href_stack:
                        self.href_stack.pop()

            _HeroHTMLParser().feed(hero_text)

            remote_badge_re = re.compile(
                r"^https?://(?:img\.shields\.io/|badgen\.net/|badge\.fury\.io/|"
                r"github\.com/[^/\s]+/[^/\s]+/actions/workflows/[^/\s]+/badge\.svg)",
                re.IGNORECASE,
            )
            placeholder_badge_re = re.compile(
                r"(?:^|[-_/.?&=]|%20)(?:todo|tbd|placeholder|coming[-_ ]?soon)(?:$|[-_/.?&=]|%20)",
                re.IGNORECASE,
            )
            placeholder_hosts = {"example.com", "example.org", "example.net", "localhost", "127.0.0.1"}
            valid_img_exts = {".svg", ".png", ".webp", ".jpg", ".jpeg", ".gif", ".avif"}

            def _is_badge_src(src: str) -> bool:
                if remote_badge_re.match(src):
                    return True
                if src.startswith("/") or scheme_re.match(src):
                    return False
                clean = src.split("#", 1)[0].split("?", 1)[0]
                p = pathlib.PurePosixPath(clean)
                if p.suffix.lower() != ".svg":
                    return False
                stem = p.stem.lower()
                parts_lower = [part.lower() for part in p.parts[:-1]]
                return stem.startswith(("badge-", "badge_")) or stem.endswith(("-badge", "_badge")) or "badges" in parts_lower

            def _validate_local_image(src: str, label: str) -> bool:
                nonlocal broken_links
                clean = src.split("#", 1)[0].split("?", 1)[0]
                if not clean or clean.startswith("/") or scheme_re.match(clean):
                    errors.append(f"README.md: {label} must use a repository-relative local asset path -> {src}")
                    return False
                resolved = (root / clean).resolve()
                try:
                    in_repo = resolved.is_relative_to(root.resolve())
                except AttributeError:  # pragma: no cover
                    in_repo = str(resolved).startswith(str(root.resolve()) + os.sep)
                if not in_repo or not resolved.is_file():
                    errors.append(f"README.md: broken local {label} asset -> {src} (file does not exist)")
                    broken_links += 1
                    return False
                if resolved.suffix.lower() not in valid_img_exts:
                    errors.append(f"README.md: unsupported {label} image format -> {src}")
                    return False
                if resolved.stat().st_size == 0:
                    errors.append(f"README.md: empty {label} asset file -> {src}")
                    return False
                if resolved.suffix.lower() == ".svg":
                    svg_txt = resolved.read_text(encoding="utf-8", errors="replace")
                    if "<svg" not in svg_txt.lower():
                        errors.append(f"README.md: invalid SVG {label} asset (missing <svg>) -> {src}")
                        return False
                return True

            def _validate_href(href: str, context: str) -> bool:
                nonlocal broken_links
                h = href.strip()
                if not h or h == "#":
                    errors.append(f"README.md: {context} target link cannot be empty or bare '#'")
                    return False
                if scheme_re.match(h):
                    parsed = urllib.parse.urlparse(h)
                    if parsed.scheme.lower() != "https" or not parsed.netloc:
                        errors.append(f"README.md: {context} external link must use https:// -> {h}")
                        return False
                    host = (parsed.hostname or "").lower()
                    if host in placeholder_hosts or "your-org" in host or "your_org" in h.lower() or "your_repo" in h.lower():
                        errors.append(f"README.md: {context} link uses placeholder target -> {h}")
                        return False
                    return True
                if h.startswith("/"):
                    errors.append(f"README.md: {context} link must be repository-relative or https:// -> {h}")
                    return False
                if "#" in h:
                    t_path, anchor = h.split("#", 1)
                else:
                    t_path, anchor = h, ""
                resolved = readme_path.resolve() if not t_path else (root / t_path).resolve()
                if not resolved.exists():
                    errors.append(f"README.md: broken {context} link target -> {h} (target does not exist)")
                    broken_links += 1
                    return False
                if anchor and resolved.is_file() and resolved.suffix.lower() == ".md":
                    if anchor.lower() not in get_slugs(resolved):
                        errors.append(f"README.md: broken {context} markdown anchor -> {h}")
                        broken_links += 1
                        return False
                return True

            banner_candidates = [img for img in hero_images if not _is_badge_src(img["src"])]
            badge_candidates = [img for img in hero_images if _is_badge_src(img["src"])]

            if cfg["require_readme_banner"]:
                for psrc in picture_sources:
                    if not scheme_re.match(psrc) and not psrc.startswith("/"):
                        _validate_local_image(psrc, "hero banner <source>")
                if not banner_candidates:
                    errors.append(
                        "README.md: missing hero banner image before first '##' section -> "
                        "add a local banner asset (e.g., assets/<repo>-banner.svg, 1280x320) via "
                        "<img src=\"...\" width=\"820\" alt=\"...\" /> or ![alt](...)"
                    )
                else:
                    valid_local_banners = 0
                    for b in banner_candidates:
                        src = b["src"]
                        if scheme_re.match(src) or src.startswith("/"):
                            continue
                        if _validate_local_image(src, "hero banner"):
                            if not b["alt"]:
                                errors.append(f"README.md: hero banner missing alt text -> {src}")
                            else:
                                valid_local_banners += 1
                            if b["href"] is not None:
                                _validate_href(b["href"], "hero banner")
                    if valid_local_banners > 0:
                        readme_banner_found = True
                    elif all(scheme_re.match(b["src"]) or b["src"].startswith("/") for b in banner_candidates):
                        errors.append(
                            "README.md: hero banner must reference a local asset file "
                            "(e.g., assets/<repo>-banner.svg), not an external URL"
                        )

            if cfg["require_readme_badges"]:
                min_badges = max(1, int(cfg["readme_min_badges"]))
                unlinked_badges = 0
                for b in badge_candidates:
                    src = b["src"]
                    href = b["href"]
                    src_ok = True
                    if remote_badge_re.match(src):
                        if not src.lower().startswith("https://"):
                            errors.append(f"README.md: badge URL must use https:// -> {src}")
                            src_ok = False
                        elif placeholder_badge_re.search(urllib.parse.urlparse(src).path):
                            errors.append(f"README.md: placeholder claim in badge URL -> {src}")
                            src_ok = False
                    else:
                        src_ok = _validate_local_image(src, "badge")
                    if href is None:
                        unlinked_badges += 1
                        continue
                    href_ok = _validate_href(href, "badge")
                    if src_ok and href_ok:
                        readme_badges_count += 1
                if readme_badges_count < min_badges:
                    hint = (
                        f" ({unlinked_badges} unlinked badge(s) found — wrap badges in real target links)"
                        if unlinked_badges
                        else ""
                    )
                    errors.append(
                        f"README.md: found {readme_badges_count} valid linked badge(s), need >= {min_badges} "
                        f"before first '##' section (img.shields.io flat-square or local assets/badge-*.svg){hint}"
                    )

    report = {
        "ok": len(errors) == 0,
        "root": str(root),
        "mode": repo_mode,
        "agents_lines": agents_lines,
        "agents_bytes": agents_bytes,
        "agents_max_lines": int(cfg["agents_max_lines"]),
        "decisions_bytes": decisions_bytes,
        "decisions_max_bytes": decisions_max_bytes,
        "god_file_max_lines": god_file_max_lines,
        "skills_count": len(skill_files),
        "md_count": len(md_files),
        "broken_links": broken_links,
        "readme_banner": readme_banner_found,
        "readme_badges": readme_badges_count,
        "inventory": {k: len(v) for k, v in inventory.items()},
        "errors": errors,
    }
    return report, (1 if errors else 0)


def run_self_test() -> int:
    failures: list[str] = []
    base_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}

    def make_valid(p: pathlib.Path) -> None:
        for child in list(p.iterdir()):
            if child.name == ".git":
                continue
            if child.is_dir() and not child.is_symlink():
                import shutil
                shutil.rmtree(child)
            else:
                child.unlink()
        (p / "README.md").write_text("# Demo\n[AGENTS](AGENTS.md)\n", encoding="utf-8")
        (p / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
        (p / "CLAUDE.md").write_text("@AGENTS.md\n", encoding="utf-8")
        s = p / ".agents/skills/demo"
        s.mkdir(parents=True, exist_ok=True)
        (s / "SKILL.md").write_text("---\nname: demo\ndescription: Valid skill.\n---\n# Demo\n", encoding="utf-8")
        sub = p / "pkg"
        sub.mkdir(exist_ok=True)
        (sub / "README.md").write_text("# Pkg\nThin pointer.\n", encoding="utf-8")

    def run_check(p: pathlib.Path, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        env = dict(base_env)
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", SCRIPT_PATH, "--root", str(p), "--json"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    with tempfile.TemporaryDirectory() as td:
        p = pathlib.Path(td).resolve()
        # 1. Valid fixture passes
        make_valid(p)
        r = run_check(p, {"REQUIRE_SKILLS": "1"})
        if r.returncode != 0 or not json.loads(r.stdout).get("ok"):
            failures.append(f"valid fixture failed: {r.stdout} {r.stderr}")

        # 2. Capitalized Docs/ caught (case-insensitive)
        (p / "Docs").mkdir()
        if run_check(p).returncode == 0:
            failures.append("capitalized Docs/ was missed")

        # 3. specs/ and nested notes/ caught
        make_valid(p)
        (p / "specs").mkdir()
        if run_check(p).returncode == 0:
            failures.append("specs/ dir was missed")

        make_valid(p)
        (p / "pkg/notes").mkdir(parents=True)
        (p / "pkg/notes/GOTCHAS.md").write_text("# Gotchas\n", encoding="utf-8")
        if run_check(p).returncode == 0:
            failures.append("nested notes/ dir was missed")

        # 4. Root TODO.md caught
        make_valid(p)
        (p / "TODO.md").write_text("- item\n", encoding="utf-8")
        if run_check(p).returncode == 0:
            failures.append("root TODO.md was missed")

        # 5. CLAUDE.md symlink or wrong body caught
        make_valid(p)
        (p / "CLAUDE.md").unlink()
        (p / "CLAUDE.md").symlink_to("AGENTS.md")
        if run_check(p).returncode == 0:
            failures.append("symlink CLAUDE.md was missed")

        # 6. Bare root skills/ invisible to AGY/Codex caught
        make_valid(p)
        (p / "skills/hidden").mkdir(parents=True)
        (p / "skills/hidden/SKILL.md").write_text("---\nname: hidden\ndescription: Hidden.\n---\n", encoding="utf-8")
        if run_check(p).returncode == 0:
            failures.append("bare root skills/ trap was missed")

        # 7. Nested README duplicate ## Rejected heading caught
        make_valid(p)
        (p / "pkg/README.md").write_text("# Pkg\n\n## Rejected\n- bad\n", encoding="utf-8")
        if run_check(p).returncode == 0:
            failures.append("nested README ## Rejected heading was missed")

        # 8. Oversized nested README caught
        make_valid(p)
        (p / "pkg/README.md").write_text("# Pkg\n" + ("line\n" * 65), encoding="utf-8")
        if run_check(p).returncode == 0:
            failures.append("oversized nested README was missed")

        # 9. Invalid Mermaid header caught
        make_valid(p)
        (p / "README.md").write_text("# Demo\n```mermaid\ngantt\n  title nope\n```\n", encoding="utf-8")
        if run_check(p).returncode == 0:
            failures.append("unsupported mermaid diagram was missed")

        # 10. Empty YAML block description + indented metadata key caught
        make_valid(p)
        (p / ".agents/skills/demo/SKILL.md").write_text(
            "---\nname: demo\ndescription:\nmetadata:\n  author: x\n---\n# Demo\n",
            encoding="utf-8",
        )
        if run_check(p).returncode == 0:
            failures.append("empty description + indented metadata key was missed")

        # 11. Broken relative link caught
        make_valid(p)
        (p / "README.md").write_text("# Demo\n[Dead](missing.md)\n", encoding="utf-8")
        if run_check(p).returncode == 0:
            failures.append("broken relative link was missed")

        # 12. Broken markdown #anchor caught
        make_valid(p)
        (p / "README.md").write_text("# Demo\n[BadAnchor](AGENTS.md#nonexistent-heading)\n", encoding="utf-8")
        if run_check(p).returncode == 0:
            failures.append("broken markdown #anchor was missed")

        # 13. mode="fork" ignores upstream Docs/, bare skills/, & broken upstream links,
        #     while catching violations in untracked, staged, or committed fork delta.
        fk = pathlib.Path(td) / "fork-test"
        fk.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(fk)], check=True)
        subprocess.run(["git", "-C", str(fk), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(fk), "config", "user.name", "T"], check=True)
        (fk / "Docs").mkdir()
        (fk / "Docs/PRD.md").write_text("# Upstream PRD\n[Broken](nope.md)\n", encoding="utf-8")
        (fk / "skills/upstream-tool").mkdir(parents=True)
        (fk / "skills/upstream-tool/SKILL.md").write_text("# upstream non-standard skill\n", encoding="utf-8")
        (fk / "README.md").write_text("# Upstream\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(fk), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(fk), "commit", "-q", "--no-verify", "-m", "upstream"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(fk), "branch", "upstream-base"], check=True, capture_output=True)
        (fk / ".agents/rules").mkdir(parents=True)
        (fk / ".agents/contract.toml").write_text(
            '[repo]\nmode = "fork"\nupstream_ref = "upstream-base"\n[docs]\nagents_max_lines = 40\n',
            encoding="utf-8",
        )
        (fk / ".agents/rules/fork.md").write_text("# Fork rules\nSee [README](../../README.md).\n", encoding="utf-8")
        if run_check(fk).returncode != 0:
            failures.append("mode='fork' failed on clean fork overlay over legacy upstream Docs/ + skills/")
        # Negative control A: staged fork file with broken link (pre-commit scenario)
        (fk / ".agents/rules/fork.md").write_text("# Fork\n[Dead](missing.md)\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(fk), "add", ".agents/rules/fork.md"], check=True)
        if run_check(fk).returncode == 0:
            failures.append("mode='fork' missed broken link in staged fork delta")
        (fk / ".agents/rules/fork.md").write_text("# Fork\nClean.\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(fk), "add", ".agents/rules/fork.md"], check=True)
        # Negative control B: fork adds a new file under upstream Docs/
        (fk / "Docs/fork-note.md").write_text("# Bad\n", encoding="utf-8")
        if run_check(fk).returncode == 0:
            failures.append("mode='fork' missed new fork file inside Docs/")

        # 14. Valid HTML hero banner + 2 linked shields.io flat-square badges passes
        make_valid(p)
        (p / "assets").mkdir(exist_ok=True)
        (p / "assets/demo-banner.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1280 320"><rect width="1280" height="320"/></svg>\n',
            encoding="utf-8",
        )
        (p / "README.md").write_text(
            '<p align="center"><img src="assets/demo-banner.svg" width="820" alt="Demo banner" /></p>\n'
            '<p align="center">\n'
            '  <a href="AGENTS.md"><img src="https://img.shields.io/badge/Docs-AGENTS.md-6ec49c?style=flat-square" alt="Docs" /></a>\n'
            '  <a href="#start-here"><img src="https://img.shields.io/badge/Tier-2-efe9df?style=flat-square" alt="Tier 2" /></a>\n'
            '</p>\n\n## Start here\n\nSee [AGENTS](AGENTS.md).\n',
            encoding="utf-8",
        )
        r_vis_html = run_check(p, {"REQUIRE_README_BANNER": "1", "REQUIRE_README_BADGES": "1"})
        if r_vis_html.returncode != 0 or json.loads(r_vis_html.stdout).get("readme_badges") != 2:
            failures.append(f"valid HTML banner + shields badges failed: {r_vis_html.stdout} {r_vis_html.stderr}")

        # 15. Valid Markdown banner + 2 linked local assets/badge-*.svg passes
        (p / "assets/badge-one.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg" width="80" height="24"></svg>\n', encoding="utf-8")
        (p / "assets/badge-two.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg" width="80" height="24"></svg>\n', encoding="utf-8")
        (p / "README.md").write_text(
            '![Demo banner](assets/demo-banner.svg)\n\n'
            '[![One](assets/badge-one.svg)](AGENTS.md)\n'
            '[![Two](assets/badge-two.svg)](https://github.com/Bulkhead-Studio/agent-os)\n\n'
            '## Start here\n\nClean.\n',
            encoding="utf-8",
        )
        r_vis_md = run_check(p, {"REQUIRE_README_BANNER": "1", "REQUIRE_README_BADGES": "1"})
        if r_vis_md.returncode != 0 or json.loads(r_vis_md.stdout).get("readme_badges") != 2:
            failures.append(f"valid MD banner + local SVG badges failed: {r_vis_md.stdout} {r_vis_md.stderr}")

        def assert_fails_with(res: subprocess.CompletedProcess[str], needle: str, label: str) -> None:
            if res.returncode != 1:
                failures.append(f"{label}: expected rc=1, got rc={res.returncode} ({res.stderr.strip()[:160]})")
                return
            try:
                data = json.loads(res.stdout)
            except json.JSONDecodeError as exc:
                failures.append(f"{label}: invalid JSON (possible runtime crash): {exc}; stderr={res.stderr.strip()[:160]}")
                return
            errs = " | ".join(data.get("errors", []))
            if data.get("ok") is not False or needle not in errs:
                failures.append(f"{label}: expected error containing {needle!r}, got {errs!r}")

        # 16. Negative control: missing hero banner (even with 2 valid badges) caught
        (p / "README.md").write_text(
            '# Demo\n\n'
            '[![One](assets/badge-one.svg)](AGENTS.md)\n'
            '[![Two](assets/badge-two.svg)](CLAUDE.md)\n',
            encoding="utf-8",
        )
        assert_fails_with(
            run_check(p, {"REQUIRE_README_BANNER": "1", "REQUIRE_README_BADGES": "1"}),
            "missing hero banner",
            "missing hero banner (badges-only README)",
        )

        # 17. Negative control: broken local hero banner path caught
        (p / "README.md").write_text(
            '<p align="center"><img src="assets/missing-banner.svg" width="820" alt="Missing" /></p>\n',
            encoding="utf-8",
        )
        assert_fails_with(
            run_check(p, {"REQUIRE_README_BANNER": "1"}),
            "broken local hero banner asset",
            "broken local hero banner path",
        )

        # 18. Negative control: fewer than 2 badges (banner + 1 badge) caught
        (p / "README.md").write_text(
            '![Demo banner](assets/demo-banner.svg)\n'
            '[![One](assets/badge-one.svg)](AGENTS.md)\n',
            encoding="utf-8",
        )
        assert_fails_with(
            run_check(p, {"REQUIRE_README_BANNER": "1", "REQUIRE_README_BADGES": "1"}),
            "valid linked badge(s), need >= 2",
            "single badge (< 2)",
        )

        # 19. Negative control: unlinked badges caught
        (p / "README.md").write_text(
            '![Demo banner](assets/demo-banner.svg)\n'
            '![One](https://img.shields.io/badge/One-1-blue)\n'
            '![Two](https://img.shields.io/badge/Two-2-green)\n',
            encoding="utf-8",
        )
        assert_fails_with(
            run_check(p, {"REQUIRE_README_BANNER": "1", "REQUIRE_README_BADGES": "1"}),
            "unlinked badge(s)",
            "unlinked badges",
        )

        # 20. Negative control: badge pointing to nonexistent target or placeholder host caught
        (p / "README.md").write_text(
            '![Demo banner](assets/demo-banner.svg)\n'
            '[![One](assets/badge-one.svg)](MISSING_FILE.md)\n'
            '[![Two](assets/badge-two.svg)](https://example.com/fake)\n',
            encoding="utf-8",
        )
        assert_fails_with(
            run_check(p, {"REQUIRE_README_BANNER": "1", "REQUIRE_README_BADGES": "1"}),
            "broken badge link target",
            "broken/placeholder badge links",
        )

        # 21. Negative control: missing local badge SVG asset caught
        (p / "README.md").write_text(
            '![Demo banner](assets/demo-banner.svg)\n'
            '[![One](assets/badge-one.svg)](AGENTS.md)\n'
            '[![Missing](assets/badge-missing.svg)](CLAUDE.md)\n',
            encoding="utf-8",
        )
        assert_fails_with(
            run_check(p, {"REQUIRE_README_BANNER": "1", "REQUIRE_README_BADGES": "1"}),
            "broken local badge asset",
            "missing local badge SVG file",
        )

        # 22. Backward compatibility: legacy repo without banner/badges/decisions/god-file passes when omitted
        make_valid(p)
        (p / ".agents/contract.toml").write_text("[repo]\ntier = 2\n[docs]\nagents_max_lines = 40\n", encoding="utf-8")
        (p / "DECISIONS.md").write_text("# Decisions\n" + ("x" * 25000) + "\n", encoding="utf-8")
        if run_check(p).returncode != 0:
            failures.append("legacy contract without require_readme_banner/badges/decisions_max_bytes failed unexpectedly")

        # 23. Active DECISIONS.md size cap: passes under cap, fails over cap naming DECISIONS-ARCHIVE.md
        make_valid(p)
        (p / ".agents/contract.toml").write_text(
            "[repo]\ntier = 2\n[docs]\nagents_max_lines = 40\ndecisions_max_bytes = 200\n",
            encoding="utf-8",
        )
        (p / "DECISIONS.md").write_text("# Decisions\n- Small entry.\n", encoding="utf-8")
        if run_check(p).returncode != 0:
            failures.append("DECISIONS.md within decisions_max_bytes failed unexpectedly")
        (p / "DECISIONS.md").write_text("# Decisions\n" + ("- entry\n" * 40), encoding="utf-8")
        assert_fails_with(
            run_check(p),
            "DECISIONS-ARCHIVE.md",
            "oversized DECISIONS.md",
        )

        # 24. God-file diff ratchet: unstaged/staged/HEAD~1..HEAD growth > cap fails naming codebase-deepen;
        #     net-negative refactor and <= cap edits pass.
        gf = pathlib.Path(td) / "god-file-test"
        gf.mkdir()
        subprocess.run(["git", "init", "-q", "-b", "main", str(gf)], check=True)
        subprocess.run(["git", "-C", str(gf), "config", "user.email", "t@example.com"], check=True)
        subprocess.run(["git", "-C", str(gf), "config", "user.name", "T"], check=True)
        (gf / "README.md").write_text("# GF\n", encoding="utf-8")
        (gf / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
        (gf / "CLAUDE.md").write_text("@AGENTS.md\n", encoding="utf-8")
        (gf / ".agents").mkdir()
        (gf / ".agents/contract.toml").write_text(
            "[repo]\ntier = 1\n[gates]\ngod_file_max_lines = 2000\n",
            encoding="utf-8",
        )
        big_py = gf / "big.py"
        small_py = gf / "small.py"
        big_lines = [f"X_{i} = {i}" for i in range(2005)]
        big_py.write_text("\n".join(big_lines) + "\n", encoding="utf-8")
        small_py.write_text("A = 1\nB = 2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(gf), "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(gf), "commit", "-q", "--no-verify", "-m", "initial"], check=True, capture_output=True)

        # 24a. Net-positive edit to small file (<=2000L) passes
        small_py.write_text("A = 1\nB = 2\nC = 3\n", encoding="utf-8")
        if run_check(gf).returncode != 0:
            failures.append("god-file ratchet false-flagged edit to <=2000L file")
        small_py.write_text("A = 1\nB = 2\n", encoding="utf-8")

        # 24b. Unstaged net-positive growth to >2000L file fails naming codebase-deepen
        big_py.write_text("\n".join(big_lines + ["EXTRA_1 = 1", "EXTRA_2 = 2"]) + "\n", encoding="utf-8")
        assert_fails_with(run_check(gf), "codebase-deepen", "god-file unstaged growth")

        # 24c. Staged net-positive growth to >2000L file fails naming codebase-deepen
        subprocess.run(["git", "-C", str(gf), "add", "big.py"], check=True)
        assert_fails_with(run_check(gf), "codebase-deepen", "god-file staged growth")

        # 24d. Net-negative edit (+1/-4) on >2000L file passes
        shrunk = big_lines[:-4] + ["REFACTORED = 1"]
        big_py.write_text("\n".join(shrunk) + "\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(gf), "add", "big.py"], check=True)
        if run_check(gf).returncode != 0:
            failures.append("god-file ratchet rejected net-negative edit (+1/-4) on >2000L file")

        # 24e. Committed net-positive growth fails when working tree is clean (HEAD~1..HEAD)
        big_py.write_text("\n".join(big_lines + ["COMMITTED_1 = 1", "COMMITTED_2 = 2"]) + "\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(gf), "add", "big.py"], check=True)
        subprocess.run(["git", "-C", str(gf), "commit", "-q", "--no-verify", "-m", "grow god file"], check=True, capture_output=True)
        assert_fails_with(run_check(gf), "codebase-deepen", "god-file clean HEAD~1..HEAD growth")

        # 24f. Committed net-negative refactor passes when working tree is clean (HEAD~1..HEAD)
        big_py.write_text("\n".join(big_lines[:-3] + ["CLEAN = 1"]) + "\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(gf), "add", "big.py"], check=True)
        subprocess.run(["git", "-C", str(gf), "commit", "-q", "--no-verify", "-m", "shrink god file"], check=True, capture_output=True)
        if run_check(gf).returncode != 0:
            failures.append("god-file ratchet rejected clean HEAD~1..HEAD net-negative commit")

        # 24g. Pure `git mv` of >2000L file passes even when `diff.renames=false`
        subprocess.run(["git", "-C", str(gf), "config", "diff.renames", "false"], check=True)
        subprocess.run(["git", "-C", str(gf), "mv", "big.py", "moved_big.py"], check=True)
        if run_check(gf).returncode != 0:
            failures.append("god-file ratchet false-flagged staged pure git mv under diff.renames=false")
        subprocess.run(["git", "-C", str(gf), "commit", "-q", "--no-verify", "-m", "rename god file"], check=True, capture_output=True)
        if run_check(gf).returncode != 0:
            failures.append("god-file ratchet false-flagged committed pure git mv under diff.renames=false")

        # 24h. Staged growth on >2000L file cannot be masked by reverting working-tree copy + dirty unrelated file
        moved_py = gf / "moved_big.py"
        orig_moved = moved_py.read_text(encoding="utf-8")
        moved_py.write_text(orig_moved + "STAGED_GROWTH_1 = 1\nSTAGED_GROWTH_2 = 2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(gf), "add", "moved_big.py"], check=True)
        moved_py.write_text(orig_moved, encoding="utf-8")
        small_py.write_text("A = 1\nB = 2\nUNRELATED_DIRTY = 1\n", encoding="utf-8")
        assert_fails_with(run_check(gf), "codebase-deepen", "god-file staged growth masked by unrelated dirty file")

    payload = {"ok": len(failures) == 0, "controls": 30, "failures": failures}
    if JSON_MODE:
        print(json.dumps(payload))
    elif failures:
        for f in failures:
            print(f"check-docs: self-test error: {f}", file=sys.stderr)
        return 1
    else:
        print("check-docs: self-test ok (valid + 29 negative/fork/visual/decisions/god-file controls)")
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
        print(f"check-docs: error: {err}", file=sys.stderr)
    print(
        f"check-docs: failed with {len(report['errors'])} issue(s). "
        "Fix reported paths/frontmatter/budgets and re-run.",
        file=sys.stderr,
    )
    sys.exit(rc)

print(
    f"check-docs: ok (AGENTS.md {report['agents_lines']}L <= {report['agents_max_lines']}L, "
    f"{report['skills_count']} skill(s), {report['md_count']} markdown file(s), "
    f"{report['broken_links']} broken links)"
)
PY
