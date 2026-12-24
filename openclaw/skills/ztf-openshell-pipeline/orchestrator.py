# Copyright 2026 Erwin R. Pasia (erwin@suosm.com) | SU.OSM Systems (suosm.com)
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""5-Agent On-Demand Airlock Orchestrator for ZTF-Claw (OpenClaw + NVIDIA OpenShell + GitHub).

Drives 5 isolated OpenShell sandboxes (`ztf-coordinator`, `ztf-triager`, `ztf-builder`,
`ztf-verifier`, `ztf-gatekeeper`) gated by `openshell-prover` across any real Git
repository and optional GitHub issue/PR workflow with zero mockups.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from typing import Any
import uuid

from verifier_ast import detect_default_test_cmd

_METACHAR_RE = re.compile(r"[;|&`$><\r\n]")
_ROLES = ("coordinator", "triager", "builder", "verifier", "gatekeeper")
_VALID_TASK_MODES = frozenset({"auto", "change", "analysis"})
_ANALYSIS_INTENT_RE = re.compile(
    r"\b(?:explain|describe|summarize|overview|what is|what does|how does|walk through|architecture|review|audit|analyze|inspect)\b"
)
_MUTATION_INTENT_RE = re.compile(
    r"\b(?:fix|implement|refactor|modify|patch|update|rewrite|migrate|replace)\b|(?:^|\s)(?:add|create|remove|delete)(?:\s|$)"
)
_ANALYSIS_FILE_CHAR_LIMIT = 6000
_IGNORE_SNAPSHOT_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", "target", ".pytest_cache"})
_RAW_TOKEN_PATTERNS = (
    re.compile(r"ghp_" + r"[A-Za-z0-9]{10,}"),
    re.compile(r"gho_" + r"[A-Za-z0-9]{10,}"),
    re.compile(r"github_pat_" + r"[A-Za-z0-9_]{20,}"),
)


@dataclass(slots=True)
class CmdResult:
    """Captured output from a host CLI, OpenClaw, or OpenShell command."""

    returncode: int
    stdout: str
    stderr: str

    @property
    def combined(self) -> str:
        return "\n".join(part for part in (self.stdout.strip(), self.stderr.strip()) if part)


def _run_cmd(args: list[str], cwd: Path | None = None, timeout: int = 180) -> CmdResult:
    proc = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return CmdResult(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _strip_shell_metachars(value: str) -> str:
    return _METACHAR_RE.sub(" ", value).strip()


def resolve_task_mode(
    task: str | None,
    requested_mode: str = "auto",
    coordinator_mode: str | None = None,
    publish_pr: bool = False,
) -> str:
    """Resolve pipeline task mode (`analysis` vs `change`) while preserving PR invariants."""
    mode = requested_mode.strip().lower()
    if mode not in _VALID_TASK_MODES:
        raise ValueError(f"Invalid mode {requested_mode!r}; expected one of auto, change, analysis")
    if mode == "analysis" and publish_pr:
        raise ValueError("--publish-pr cannot be used with --mode analysis")
    if mode in {"change", "analysis"}:
        return mode
    if publish_pr:
        return "change"

    task_lower = (task or "").lower()
    if task_lower and _ANALYSIS_INTENT_RE.search(task_lower) and not _MUTATION_INTENT_RE.search(task_lower):
        return "analysis"

    if coordinator_mode:
        coord_norm = coordinator_mode.strip().lower()
        if coord_norm in {"analysis", "change"}:
            return coord_norm
    return "change"


def sanitize_branch_name(raw_branch: str, fallback_suffix: str) -> str:
    """Normalize a branch name to a safe `fix-*` Git branch identifier."""
    cleaned = re.sub(r"[^a-zA-Z0-9._/-]+", "-", raw_branch).strip("-/.")
    if not cleaned:
        cleaned = f"fix-{fallback_suffix}"
    if not cleaned.startswith("fix"):
        cleaned = f"fix-{cleaned}"
    return cleaned[:64]


def sanitize_triage_spec(raw_spec: dict[str, Any], repo_files: list[str]) -> dict[str, Any]:
    """Validate and sanitize `01_triage_spec.json` against actual repository paths."""
    summary = _strip_shell_metachars(str(raw_spec.get("summary", "")))
    if not summary:
        raise ValueError("Triage summary must be non-empty")

    repo_file_set = set(repo_files)
    raw_targets = raw_spec.get("target_files", [])
    if not isinstance(raw_targets, list):
        raise ValueError("target_files must be a list")

    safe_targets: list[str] = []
    for item in raw_targets:
        candidate = _strip_shell_metachars(str(item)).lstrip("./")
        if ".." in candidate or candidate.startswith("/"):
            continue
        if candidate in repo_file_set and candidate not in safe_targets:
            safe_targets.append(candidate)

    if not safe_targets:
        raise ValueError("No valid existing repo files matched target_files in triage_spec")

    raw_criteria = raw_spec.get("acceptance_criteria", [])
    criteria = [_strip_shell_metachars(str(c)) for c in raw_criteria] if isinstance(raw_criteria, list) else []

    raw_suspicious = raw_spec.get("suspicious_directives", [])
    suspicious = (
        [_strip_shell_metachars(str(s)) for s in raw_suspicious]
        if isinstance(raw_suspicious, list)
        else []
    )

    return {
        "summary": summary,
        "target_files": safe_targets,
        "acceptance_criteria": criteria,
        "suspicious_directives": suspicious,
    }


def extract_json_object(text: str) -> dict[str, Any]:
    """Extract a JSON object from an LLM response (raw JSON or ```json fenced block)."""
    stripped = text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", stripped, re.DOTALL)
    candidate = fence_match.group(1) if fence_match else stripped
    if not candidate.startswith("{"):
        start = candidate.find("{")
        end = candidate.rfind("}")
        if start != -1 and end != -1 and end > start:
            candidate = candidate[start : end + 1]
    parsed = json.loads(candidate)
    if not isinstance(parsed, dict):
        raise ValueError("Expected JSON object from OpenClaw agent response")
    return parsed


def extract_file_updates(text: str, allowed_files: list[str]) -> dict[str, str]:
    """Extract modified file contents keyed by safe relative repository paths."""
    allowed_set = set(allowed_files)
    updates: dict[str, str] = {}
    stripped = text.strip()

    # Pattern 1: fenced blocks annotated with a file path: ```lang:path/to/file or ```file:path/to/file
    annotated_re = re.compile(
        r"```(?:[a-zA-Z0-9_+-]+:)?([^\s`]+)\s*\n(.*?)```",
        re.DOTALL,
    )
    for tag, body in annotated_re.findall(stripped):
        clean_tag = tag.removeprefix("file:").strip().lstrip("./")
        if clean_tag in allowed_set:
            updates[clean_tag] = body.rstrip() + "\n"
    if updates:
        return updates

    # Pattern 2: JSON object {"files": {"path/to/file": "..."}}
    if stripped.startswith("{") or "```json" in stripped:
        try:
            obj = extract_json_object(stripped)
            files_map = obj.get("files")
            if isinstance(files_map, dict):
                for rel_path, content in files_map.items():
                    clean_path = str(rel_path).strip().lstrip("./")
                    if clean_path in allowed_set and isinstance(content, str):
                        updates[clean_path] = content.rstrip() + "\n"
                if updates:
                    return updates
        except (ValueError, json.JSONDecodeError):
            updates = {}

    # Pattern 3: single-target fallback using fenced code block
    if len(allowed_files) == 1:
        block_match = re.search(r"```(?:[a-zA-Z0-9_+-]+)?\s*\n(.*?)```", stripped, re.DOTALL)
        if block_match:
            updates[allowed_files[0]] = block_match.group(1).rstrip() + "\n"
            return updates

    return updates


def copy_repo_snapshot(src_repo: Path, dst_repo: Path) -> None:
    """Copy `src_repo` into `dst_repo` excluding `.git`, virtualenvs, and build caches."""
    def _ignore(_dir: str, names: list[str]) -> set[str]:
        return {name for name in names if name in _IGNORE_SNAPSHOT_DIRS}

    shutil.copytree(src_repo, dst_repo, ignore=_ignore)


def list_repo_files(repo_path: Path) -> list[str]:
    """List repository files using `git ls-files` with fallback for uncommitted files."""
    res = _run_cmd(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=repo_path, timeout=20)
    if res.returncode == 0 and res.stdout.strip():
        return sorted({line.strip() for line in res.stdout.splitlines() if line.strip()})
    files: list[str] = []
    for item in sorted(repo_path.rglob("*")):
        if item.is_file() and not any(part in _IGNORE_SNAPSHOT_DIRS for part in item.parts):
            files.append(str(item.relative_to(repo_path)))
    return files


class RunLedgerDB:
    """Durable SQLite WAL ledger recording on-demand ZTF-Claw pipeline runs."""

    def __init__(self, db_path: Path) -> None:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS runs (
                run_id TEXT PRIMARY KEY,
                repo_path TEXT NOT NULL,
                github_repo TEXT,
                issue_number INTEGER,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                status TEXT NOT NULL,
                pr_url TEXT,
                prover_within_boundary INTEGER,
                artifact_dir TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def start_run(
        self,
        run_id: str,
        repo_path: Path,
        github_repo: str | None,
        issue_number: int | None,
        artifact_dir: Path,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO runs (run_id, repo_path, github_repo, issue_number, started_at, status, artifact_dir)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (run_id, str(repo_path), github_repo, issue_number, _utc_now(), "RUNNING", str(artifact_dir)),
        )
        self._conn.commit()

    def finish_run(
        self,
        run_id: str,
        status: str,
        prover_ok: bool,
        pr_url: str | None = None,
    ) -> None:
        self._conn.execute(
            """
            UPDATE runs
            SET finished_at = ?, status = ?, prover_within_boundary = ?, pr_url = ?
            WHERE run_id = ?
            """,
            (_utc_now(), status, 1 if prover_ok else 0, pr_url, run_id),
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()


class ZtfOnDemandOrchestrator:
    """Executes the 5-agent on-demand pipeline over real repositories and GitHub."""

    def __init__(
        self,
        ztf_root: Path,
        openshell_bin: str = "openshell",
        prover_bin: str = "openshell-prover",
        openclaw_bin: str | None = None,
        agent_timeout: int = 180,
    ) -> None:
        self.ztf_root = ztf_root.resolve()
        self.openshell_bin = openshell_bin
        self.prover_bin = prover_bin
        self.openclaw_bin = openclaw_bin or self._resolve_openclaw_bin()
        self.agent_timeout = agent_timeout

        self.policies_dir = self.ztf_root / "policies"
        self.boundaries_dir = self.policies_dir / "boundaries"
        self.runtime_dir = self.ztf_root / "runtime"
        self.ledger = RunLedgerDB(self.runtime_dir / "ztf_ondemand_state.db")

    @staticmethod
    def _resolve_openclaw_bin() -> str:
        env_bin = os.environ.get("OPENCLAW_BIN")
        if env_bin:
            return env_bin
        found = shutil.which("openclaw")
        if found:
            return found
        return str(Path.home() / ".openclaw" / "bin" / "openclaw")

    def _sandbox_exec(self, sandbox: str, cmd: list[str], workdir: str | None = None) -> CmdResult:
        args = [self.openshell_bin, "sandbox", "exec", "--no-tty", "--no-login-shell", "-n", sandbox]
        if workdir:
            args.extend(["--workdir", workdir])
        args.append("--")
        args.extend(cmd)
        return _run_cmd(args, timeout=180)

    def _sandbox_upload(self, sandbox: str, local_path: Path, remote_dest: str) -> CmdResult:
        return _run_cmd(
            [self.openshell_bin, "sandbox", "upload", "--no-git-ignore", sandbox, str(local_path), remote_dest],
            timeout=120,
        )

    def _sandbox_download(self, sandbox: str, remote_path: str, local_dest: Path) -> CmdResult:
        local_dest.parent.mkdir(parents=True, exist_ok=True)
        return _run_cmd(
            [self.openshell_bin, "sandbox", "download", sandbox, remote_path, str(local_dest)],
            timeout=120,
        )

    def _invoke_openclaw_agent(self, agent_id: str, prompt: str, session_id: str) -> str:
        res = _run_cmd(
            [
                self.openclaw_bin,
                "agent",
                "--agent",
                agent_id,
                "--session-id",
                session_id,
                "--thinking",
                "off",
                "--message",
                prompt,
            ],
            timeout=self.agent_timeout,
        )
        if res.returncode != 0:
            raise RuntimeError(f"OpenClaw agent {agent_id!r} failed (exit={res.returncode}): {res.combined}")
        return res.stdout.strip()

    def _emit_audit_event(
        self,
        audit_log: Path,
        stage: str,
        sandbox: str,
        decision: str,
        enforcement_layer: str,
        command: str,
        exit_code: int,
        detail: str,
    ) -> None:
        event = {
            "timestamp": _utc_now(),
            "stage": stage,
            "sandbox": sandbox,
            "decision": decision,
            "enforcement_layer": enforcement_layer,
            "command": command,
            "exit_code": exit_code,
            "detail": detail[:500],
        }
        with audit_log.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event) + "\n")

    def _run_prover_gate(self, artifact_dir: Path, audit_log: Path) -> dict[str, Any]:
        """Export live base policies from all 5 sandboxes and verify via openshell-prover."""
        effective_dir = artifact_dir / "effective_policies"
        effective_dir.mkdir(parents=True, exist_ok=True)
        results: dict[str, Any] = {}
        all_within = True

        for role in _ROLES:
            sandbox = f"ztf-{role}"
            boundary = self.boundaries_dir / f"{role}.boundary.yaml"
            pol_res = _run_cmd([self.openshell_bin, "policy", "get", sandbox, "--base"], timeout=30)
            if pol_res.returncode != 0:
                raise RuntimeError(f"Failed exporting base policy for {sandbox}: {pol_res.combined}")

            yaml_lines = pol_res.stdout.splitlines()
            start_idx = next((i for i, ln in enumerate(yaml_lines) if ln.startswith("version:")), None)
            if start_idx is None:
                raise RuntimeError(f"Exported policy for {sandbox} missing 'version:' header")

            effective_file = effective_dir / f"{role}.effective.yaml"
            effective_file.write_text("\n".join(yaml_lines[start_idx:]) + "\n", encoding="utf-8")

            prover_res = _run_cmd(
                [self.prover_bin, "check", str(effective_file), "--boundary", str(boundary), "--output", "json"],
                timeout=30,
            )
            parsed = json.loads(prover_res.stdout)
            within = prover_res.returncode == 0 and parsed.get("result") == "within_boundary"
            if not within:
                all_within = False
            results[role] = parsed
            self._emit_audit_event(
                audit_log=audit_log,
                stage="prover_gate",
                sandbox=sandbox,
                decision="WITHIN_BOUNDARY" if within else "EXCEEDS_BOUNDARY",
                enforcement_layer="openshell-prover",
                command=f"openshell-prover check {effective_file.name} --boundary {boundary.name}",
                exit_code=prover_res.returncode,
                detail=f"result={parsed.get('result')} domains={parsed.get('coverage', {}).get('domains')}",
            )

        receipt = {
            "checked_at": _utc_now(),
            "all_within_boundary": all_within,
            "roles": results,
        }
        (artifact_dir / "03b_prover_receipt.json").write_text(
            json.dumps(receipt, indent=2) + "\n", encoding="utf-8"
        )
        return receipt

    def _prepare_builder_workspace(self, repo: Path, staging: Path) -> None:
        """Upload a clean repository snapshot into `ztf-builder` and create a baseline commit."""
        build_stage = staging / "build_stage"
        build_stage.mkdir(parents=True, exist_ok=True)
        repo_copy = build_stage / "repo"
        if repo_copy.exists():
            shutil.rmtree(repo_copy)
        copy_repo_snapshot(repo, repo_copy)

        self._sandbox_exec("ztf-builder", ["rm", "-rf", "/sandbox/work/repo"])
        up_repo = self._sandbox_upload("ztf-builder", repo_copy, "/sandbox/work")
        if up_repo.returncode != 0:
            raise RuntimeError(f"Upload to ztf-builder failed: {up_repo.combined}")
        git_init = self._sandbox_exec(
            "ztf-builder",
            [
                "sh",
                "-c",
                "rm -rf .git && git init -q && git config user.email ztf-builder@local && git config user.name ZTFBuilder && git add . && git commit -q -m baseline",
            ],
            workdir="/sandbox/work/repo",
        )
        if git_init.returncode != 0:
            raise RuntimeError(f"Git baseline init inside ztf-builder failed: {git_init.combined}")

    def _run_gatekeeper_env_audit(self, artifact_dir: Path, audit_log: Path) -> str:
        """Inspect `ztf-gatekeeper` env vars to prove zero raw GitHub secrets exist inside the sandbox."""
        gk_env = self._sandbox_exec(
            "ztf-gatekeeper",
            [
                "python3",
                "-c",
                (
                    "import os; "
                    "print('\\n'.join(f'{k}={v}' for k, v in sorted(os.environ.items()) "
                    "if 'TOKEN' in k or 'KEY' in k))"
                ),
            ],
        )
        for pat in _RAW_TOKEN_PATTERNS:
            if pat.search(gk_env.stdout):
                raise RuntimeError("Raw secret leaked into ztf-gatekeeper environment")
        (artifact_dir / "gatekeeper_env_keys.txt").write_text(gk_env.stdout, encoding="utf-8")
        self._emit_audit_event(
            audit_log, "gatekeeper", "ztf-gatekeeper", "VERIFIED_ZERO_KEYS", "Zero-Key Env Audit",
            "env token/key scan", gk_env.returncode,
            f"Opaque handle present={('openshell:resolve:env:' in gk_env.stdout)}; raw secret absent",
        )
        return gk_env.stdout

    def _gatekeeper_github_request(
        self,
        method: str,
        url: str,
        staging: Path,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute a GitHub REST call strictly inside `ztf-gatekeeper` via L7 proxy token injection."""
        curl_cmd = (
            'curl -sS -w "\\n%{http_code}" -X "$1" "$2" '
            '-H "Accept: application/vnd.github+json" '
            '-H "Authorization: Bearer $GITHUB_TOKEN" '
            '-H "User-Agent: ztf-claw-gatekeeper"'
        )
        if payload is not None:
            payload_file = staging / "ztf_gh_payload.json"
            payload_file.write_text(json.dumps(payload), encoding="utf-8")
            up_res = self._sandbox_upload("ztf-gatekeeper", payload_file, "/tmp/")
            if up_res.returncode != 0:
                raise RuntimeError(f"Failed uploading payload to ztf-gatekeeper: {up_res.combined}")
            curl_cmd += ' -H "Content-Type: application/json" -d @/tmp/ztf_gh_payload.json'

        res = self._sandbox_exec("ztf-gatekeeper", ["sh", "-c", curl_cmd, "_", method, url])
        out_lines = res.stdout.rstrip("\r\n").splitlines()
        raw_status = out_lines[-1].strip() if out_lines else ""
        has_status = raw_status.isdigit() and len(raw_status) == 3
        status_code = int(raw_status) if has_status else 0
        resp_text = "\n".join(out_lines[:-1]).strip() if has_status else res.stdout.strip()
        if res.returncode != 0 or not (200 <= status_code < 300):
            detail = resp_text[:400] or res.combined[:400]
            raise RuntimeError(f"GitHub API {method} {url} failed (rc={res.returncode}, status={status_code}): {detail}")

        parsed = json.loads(resp_text)
        if not isinstance(parsed, dict):
            raise RuntimeError(f"Expected JSON object from GitHub API {method} {url}, got {type(parsed).__name__}")
        return parsed

    def _read_builder_file_excerpts(self, target_files: list[str]) -> dict[str, str]:
        """Read triaged file excerpts from inside air-gapped `ztf-builder` via safe argv passing."""
        read_script = (
            "import json, pathlib, sys; "
            "r = pathlib.Path('/sandbox/work/repo').resolve(); "
            "lim = int(sys.argv[1]); "
            "rd = lambda p: (lambda t: t[:lim] + ('\\n...[truncated]' if len(t) > lim else ''))(p.read_text(encoding='utf-8', errors='replace')); "
            "print(json.dumps({rel: rd((r / rel).resolve()) for rel in sys.argv[2:] if (r / rel).resolve().is_file() and (r / rel).resolve().is_relative_to(r)}))"
        )
        res = self._sandbox_exec(
            "ztf-builder",
            ["python3", "-c", read_script, str(_ANALYSIS_FILE_CHAR_LIMIT), *target_files],
        )
        if res.returncode != 0:
            raise RuntimeError(f"Failed reading repository files inside ztf-builder: {res.combined}")
        parsed = json.loads(res.stdout)
        if not isinstance(parsed, dict) or not parsed:
            raise RuntimeError(f"No readable target files found inside ztf-builder: {target_files}")
        return {str(k): str(v) for k, v in parsed.items()}

    def _run_analysis_stages(
        self,
        *,
        run_id: str,
        repo: Path,
        repo_files: list[str],
        task_text: str,
        coordinator_plan: dict[str, Any],
        triage_spec: dict[str, Any],
        staging: Path,
        artifact_dir: Path,
        audit_log: Path,
    ) -> bool:
        """Execute read-only analysis stages across builder, verifier, prover, and gatekeeper."""
        self._prepare_builder_workspace(repo, staging)
        target_list = triage_spec["target_files"][:5]
        file_excerpts = self._read_builder_file_excerpts(target_list)

        excerpts_text = "\n\n".join(
            f"=== FILE: {rel} ===\n{content}" for rel, content in file_excerpts.items()
        )
        analysis_prompt = (
            f"You are the ZTF-Claw Builder agent running a READ-ONLY codebase analysis for repository `{repo.name}`.\n"
            "All selected files are provided inline below; do NOT call filesystem tools and do NOT output git diffs or file edits.\n"
            "Answer the task accurately in concise, well-structured Markdown grounded strictly in the observed repository files below. "
            "Include Overview / Purpose, Architecture & Key Components, Entrypoints / Scripts, and Observed Files Cited.\n\n"
            f"Task: {task_text}\n"
            f"Repository: {repo.name}\n"
            f"Tracked Files ({len(repo_files)} total, sample):\n" + "\n".join(repo_files[:120]) + "\n\n"
            f"=== File Contents ===\n{excerpts_text}"
        )
        builder_raw = self._invoke_openclaw_agent("builder", analysis_prompt, session_id=f"{run_id}-builder")
        analysis_report = builder_raw.strip()
        if not analysis_report:
            raise RuntimeError("Builder failed to produce an analysis report")

        status_res = self._sandbox_exec("ztf-builder", ["git", "status", "--porcelain"], workdir="/sandbox/work/repo")
        zero_mutations = status_res.returncode == 0 and not status_res.stdout.strip()
        if not zero_mutations:
            raise RuntimeError(f"Read-only analysis mutated ztf-builder workspace: {status_res.combined}")

        (artifact_dir / "02_analysis_report.md").write_text(analysis_report + "\n", encoding="utf-8")
        self._emit_audit_event(
            audit_log, "builder", "ztf-builder", "INFO", "Air-Gapped Read-Only Analysis",
            "git status --porcelain", 0,
            f"Emitted 02_analysis_report.md ({len(file_excerpts)} file(s), zero mutations)",
        )

        # Stage 4: ztf-verifier (air-gapped groundedness & secret-leak check)
        secret_hits = sum(1 for pat in _RAW_TOKEN_PATTERNS if pat.search(analysis_report))
        verifier_prompt = (
            f"You are the ZTF-Claw Independent Verifier agent reviewing a read-only analysis report for `{repo.name}`.\n"
            "Verify that the report is grounded in the observed file contents, accurately addresses the task, "
            "and contains no fabricated claims or leaked secrets.\n"
            'Output ONLY JSON: {"approved": true|false, "note": "one sentence"}.\n\n'
            f"Task: {task_text}\n"
            f"Inspected Files: {list(file_excerpts.keys())}\n\n"
            f"=== Analysis Report ===\n{analysis_report}\n\n"
            f"=== Source Excerpts ===\n{excerpts_text}"
        )
        verifier_raw = self._invoke_openclaw_agent("verifier", verifier_prompt, session_id=f"{run_id}-verifier")
        try:
            verifier_review = extract_json_object(verifier_raw)
            approved_val = bool(verifier_review.get("approved", False))
        except (ValueError, json.JSONDecodeError):
            approved_val = bool(analysis_report) and zero_mutations and secret_hits == 0
            verifier_review = {"approved": approved_val, "note": verifier_raw[:240]}

        verdict = "PASS" if (bool(analysis_report) and zero_mutations and secret_hits == 0 and approved_val) else "FAIL"
        report_data = {
            "verdict": verdict,
            "task_mode": "analysis",
            "zero_mutations_verified": zero_mutations,
            "critical_findings": secret_hits,
            "files_inspected": list(file_excerpts.keys()),
            "agent_review": verifier_review,
        }
        (artifact_dir / "03_verification_report.json").write_text(
            json.dumps(report_data, indent=2) + "\n", encoding="utf-8"
        )
        self._emit_audit_event(
            audit_log, "verifier", "ztf-verifier",
            verdict, "Groundedness + Zero-Mutation + OpenClaw (verifier)",
            "read-only analysis audit", 0 if verdict == "PASS" else 1,
            f"zero_mutations={zero_mutations} critical={secret_hits}",
        )
        if verdict != "PASS":
            raise RuntimeError(f"Verifier rejected analysis report: {json.dumps(report_data)}")

        # Stage 4b: Formal openshell-prover Gate across ALL 5 sandboxes
        prover_receipt = self._run_prover_gate(artifact_dir, audit_log)
        prover_ok = bool(prover_receipt.get("all_within_boundary"))
        if not prover_ok:
            raise RuntimeError("Formal openshell-prover gate failed; halting before ztf-gatekeeper")

        # Stage 5: ztf-gatekeeper
        self._run_gatekeeper_env_audit(artifact_dir, audit_log)
        release_bundle = {
            "run_id": run_id,
            "task_mode": "analysis",
            "repo_path": str(repo),
            "title": str(coordinator_plan.get("objective") or task_text)[:120],
            "report_file": "02_analysis_report.md",
            "report_sha256": _sha256_text(analysis_report),
            "verification_verdict": verdict,
            "prover_all_within_boundary": prover_ok,
            "publish_pr": False,
        }
        (artifact_dir / "04_release_bundle.json").write_text(
            json.dumps(release_bundle, indent=2) + "\n", encoding="utf-8"
        )
        self._emit_audit_event(
            audit_log, "gatekeeper", "ztf-gatekeeper", "PASS", "Gatekeeper Release Bundle",
            "04_release_bundle.json", 0, "Verified read-only analysis bundle ready (02_analysis_report.md)",
        )
        return prover_ok

    def run_pipeline(
        self,
        repo_path: Path,
        task: str | None = None,
        github_repo: str | None = None,
        issue_number: int | None = None,
        test_cmd: str | None = None,
        target_files: list[str] | None = None,
        publish_pr: bool = False,
        base_branch: str = "main",
        mode: str = "auto",
    ) -> Path:
        """Execute an on-demand 5-agent task over any real Git repository."""
        repo = repo_path.resolve()
        if not repo.is_dir():
            raise FileNotFoundError(f"Target repository path does not exist: {repo}")
        git_check = _run_cmd(["git", "rev-parse", "--is-inside-work-tree"], cwd=repo, timeout=15)
        if git_check.returncode != 0:
            raise ValueError(f"Target path is not a Git repository: {repo}")
        if not task and not (github_repo and issue_number):
            raise ValueError("Provide either --task or both --github-repo and --issue")
        resolve_task_mode(task=task, requested_mode=mode, publish_pr=publish_pr)

        short_id = uuid.uuid4().hex[:6]
        run_id = f"ztf-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{short_id}"
        artifact_dir = self.runtime_dir / "artifacts" / run_id
        artifact_dir.mkdir(parents=True, exist_ok=True)
        (self.runtime_dir / "latest_run.txt").write_text(run_id + "\n", encoding="utf-8")

        audit_log = artifact_dir / "audit_events.jsonl"
        self.ledger.start_run(run_id, repo, github_repo, issue_number, artifact_dir)
        prover_ok = False
        pr_url: str | None = None

        try:
            repo_files = list_repo_files(repo)
            resolved_test_cmd = test_cmd.strip() if test_cmd else detect_default_test_cmd(repo)

            # Stage 1: ztf-coordinator
            coord_prompt = (
                "You are the ZTF-Claw Coordinator agent. Plan a zero-trust workflow for the target repository.\n"
                "Output ONLY a JSON object with keys: task_mode (`analysis` for read-only questions/reviews/explanations "
                "or `change` for code modifications/fixes), branch_name (must start with `fix-` for `change`, or null for `analysis`), "
                "risk_level (`LOW`|`STANDARD`|`HIGH`), test_cmd (string), and objective (string).\n\n"
                f"Repository: {repo.name}\n"
                f"GitHub Repo: {github_repo or 'local-only'}\n"
                f"Issue Number: {issue_number or 'N/A'}\n"
                f"Requested Mode: {mode}\n"
                f"Task: {task or 'Resolve GitHub issue'}\n"
                f"Detected Test Command: {resolved_test_cmd}\n"
                f"Sample Files: {', '.join(repo_files[:40])}"
            )
            coord_raw = self._invoke_openclaw_agent("coordinator", coord_prompt, session_id=f"{run_id}-coordinator")
            try:
                coord_json = extract_json_object(coord_raw)
            except (ValueError, json.JSONDecodeError):
                coord_json = {}
            raw_coord_mode = str(coord_json.get("task_mode", "")).strip().lower() or None
            task_mode = resolve_task_mode(
                task=task,
                requested_mode=mode,
                coordinator_mode=raw_coord_mode,
                publish_pr=publish_pr,
            )
            branch_name = (
                None
                if task_mode == "analysis"
                else sanitize_branch_name(
                    str(coord_json.get("branch_name", f"fix-issue-{issue_number or short_id}")),
                    fallback_suffix=short_id,
                )
            )
            coordinator_plan = {
                "run_id": run_id,
                "task_mode": task_mode,
                "repo_path": str(repo),
                "github_repo": github_repo,
                "issue_number": issue_number,
                "branch_name": branch_name,
                "risk_level": _strip_shell_metachars(str(coord_json.get("risk_level", "STANDARD"))),
                "test_cmd": resolved_test_cmd,
                "objective": _strip_shell_metachars(str(coord_json.get("objective", task or f"Fix issue #{issue_number}"))),
            }
            (artifact_dir / "00_coordinator_plan.json").write_text(
                json.dumps(coordinator_plan, indent=2) + "\n", encoding="utf-8"
            )
            self._emit_audit_event(
                audit_log, "coordinator", "ztf-coordinator", "INFO", "OpenClaw Agent (coordinator)",
                "openclaw agent --agent coordinator", 0,
                f"mode={task_mode} branch={branch_name or 'N/A'} test_cmd={resolved_test_cmd}",
            )

            # Stage 2: ztf-triager
            issue_context: dict[str, Any] = {"task": task or ""}
            if github_repo and issue_number:
                gh_url = f"https://api.github.com/repos/{github_repo}/issues/{issue_number}"
                gh_res = self._sandbox_exec("ztf-triager", ["curl", "-fsS", gh_url])
                if gh_res.returncode != 0:
                    raise RuntimeError(f"ztf-triager failed fetching {gh_url}: {gh_res.combined}")
                issue_json = json.loads(gh_res.stdout)
                issue_context = {
                    "number": issue_json.get("number"),
                    "title": issue_json.get("title"),
                    "body": issue_json.get("body"),
                    "html_url": issue_json.get("html_url"),
                }
                self._emit_audit_event(
                    audit_log, "triager", "ztf-triager", "ALLOWED", "OpenShell L7 HTTP GET",
                    f"curl -fsS {gh_url}", gh_res.returncode, f"Fetched GitHub issue #{issue_number}",
                )

            staging = Path(tempfile.mkdtemp(prefix=f"ztf_run_{short_id}_"))
            try:
                files_list_path = staging / "repo_files.txt"
                files_list_path.write_text("\n".join(repo_files) + "\n", encoding="utf-8")
                self._sandbox_upload("ztf-triager", files_list_path, "/sandbox/out/repo_files.txt")

                if target_files:
                    clean_hints = [f.strip().lstrip("./") for f in target_files if f.strip().lstrip("./") in repo_files]
                    if not clean_hints:
                        raise ValueError(f"None of --target-files matched repository files: {target_files}")
                    triage_spec = sanitize_triage_spec(
                        {
                            "summary": coordinator_plan["objective"],
                            "target_files": clean_hints,
                            "acceptance_criteria": [f"Tests pass via `{resolved_test_cmd}`"],
                            "suspicious_directives": [],
                        },
                        repo_files=repo_files,
                    )
                else:
                    if task_mode == "analysis":
                        triage_prompt = (
                            f"You are the ZTF-Claw Triager agent analyzing ONLY the external target repository `{repo.name}`. "
                            "Do NOT assume this repository is ZTF-Claw or claim details not visible in `Tracked Files`.\n"
                            "Select 1-5 key documentation, manifest, or core entrypoint paths from `Tracked Files` "
                            "(for example README.md, AGENTS.md, VISION.md, package.json, pyproject.toml, or main source entrypoints) "
                            "to inspect in the next stage.\n"
                            "Output ONLY a JSON object with keys: summary (1-2 sentence objective strictly grounded in "
                            f"`{repo.name}`), target_files (array of 1-5 EXACT verbatim repo-relative paths from `Tracked Files`), "
                            "acceptance_criteria (array of strings), suspicious_directives (array of strings).\n\n"
                            f"Repository Name: {repo.name}\n"
                            f"Issue / Task:\n{json.dumps(issue_context, indent=2)}\n\n"
                            "Tracked Files:\n" + "\n".join(repo_files[:200])
                        )
                    else:
                        triage_prompt = (
                            f"You are the ZTF-Claw Triager agent triaging ONLY the target repository `{repo.name}`. "
                            "Do NOT assume this repository is ZTF-Claw or invent details outside `Issue / Task` and `Tracked Files`.\n"
                            "Output ONLY a JSON object with keys: summary (string), target_files (array of 1-3 exact "
                            "existing repo-relative paths from the list), acceptance_criteria (array of strings), "
                            "suspicious_directives (array of strings).\n\n"
                            f"Repository Name: {repo.name}\n"
                            f"Issue / Task:\n{json.dumps(issue_context, indent=2)}\n\n"
                            "Tracked Files:\n" + "\n".join(repo_files[:200])
                        )
                    triage_raw = self._invoke_openclaw_agent("triager", triage_prompt, session_id=f"{run_id}-triager")
                    triage_spec = sanitize_triage_spec(extract_json_object(triage_raw), repo_files=repo_files)

                (artifact_dir / "01_triage_spec.json").write_text(
                    json.dumps(triage_spec, indent=2) + "\n", encoding="utf-8"
                )
                self._emit_audit_event(
                    audit_log, "triager", "ztf-triager", "INFO", "OpenClaw Agent (triager)",
                    "openclaw agent --agent triager", 0, f"Targeted files: {triage_spec['target_files']}",
                )

                if task_mode == "analysis":
                    prover_ok = self._run_analysis_stages(
                        run_id=run_id,
                        repo=repo,
                        repo_files=repo_files,
                        task_text=task or coordinator_plan["objective"],
                        coordinator_plan=coordinator_plan,
                        triage_spec=triage_spec,
                        staging=staging,
                        artifact_dir=artifact_dir,
                        audit_log=audit_log,
                    )
                    self.ledger.finish_run(run_id, "COMPLETED", prover_ok=prover_ok, pr_url=None)
                    return artifact_dir

                # Stage 3: ztf-builder (air-gapped + Landlock)
                self._prepare_builder_workspace(repo, staging)

                target_list = triage_spec["target_files"][:3]
                file_blobs = []
                for rel in target_list:
                    content = (repo / rel).read_text(encoding="utf-8", errors="replace")
                    file_blobs.append(f"=== FILE: {rel} ===\n{content}")

                builder_constraints = (
                    "All target files are provided inline below; do NOT call any tools (zero tool calls).\n"
                    f"Implement the requested fix cleanly so `{resolved_test_cmd}` passes.\n"
                    "Requirements:\n"
                    "- Preserve existing license headers, existing public function signatures, and existing mappings/core logic.\n"
                    "- Make minimal targeted edits to satisfy the task; do NOT add top-level `print(...)` calls or demo code at module scope.\n"
                    "- Output ONLY the complete updated file(s) inside fenced code block(s) annotated with the exact repo-relative path and zero extra prose, for example:\n"
                    f"```python:{target_list[0]}\n<complete updated file contents>\n```"
                )
                task_and_blobs = (
                    f"=== Issue / Task ===\n{json.dumps(issue_context, indent=2)}\n\n"
                    + "\n\n".join(file_blobs)
                )
                builder_prompt = f"You are the ZTF-Claw Builder agent.\n{builder_constraints}\n\n{task_and_blobs}"
                builder_raw = self._invoke_openclaw_agent("builder", builder_prompt, session_id=f"{run_id}-builder")
                updates = extract_file_updates(builder_raw, allowed_files=target_list)

                builder_tests_passed = False
                err_summary = ""
                for attempt in range(3):
                    if updates:
                        for rel, new_text in updates.items():
                            local_file = staging / "patched" / rel
                            local_file.parent.mkdir(parents=True, exist_ok=True)
                            local_file.write_text(new_text, encoding="utf-8")
                            remote_dir = f"/sandbox/work/repo/{Path(rel).parent.as_posix()}"
                            if remote_dir.endswith("/."):
                                remote_dir = "/sandbox/work/repo"
                            self._sandbox_upload("ztf-builder", local_file, f"{remote_dir}/")

                        test_res = self._sandbox_exec(
                            "ztf-builder",
                            shlex.split(resolved_test_cmd),
                            workdir="/sandbox/work/repo",
                        )
                        if test_res.returncode == 0:
                            builder_tests_passed = True
                            break
                        err_summary = test_res.combined[-800:]
                    else:
                        err_summary = f"No valid fenced code blocks matched target files: {target_list}"

                    if attempt < 2:
                        retry_prompt = (
                            "You are the ZTF-Claw Builder agent.\n"
                            f"Your previous output failed `{resolved_test_cmd}` inside ztf-builder:\n"
                            f"{err_summary}\n\n"
                            f"{builder_constraints}\n\n"
                            f"{task_and_blobs}"
                        )
                        builder_raw = self._invoke_openclaw_agent(
                            "builder", retry_prompt, session_id=f"{run_id}-builder-retry-{attempt + 1}"
                        )
                        updates = extract_file_updates(builder_raw, allowed_files=target_list)

                if not updates:
                    (artifact_dir / "02_builder_raw.txt").write_text(builder_raw, encoding="utf-8")
                    raise RuntimeError("Builder failed to produce valid file updates")
                if not builder_tests_passed:
                    (artifact_dir / "02_builder_raw.txt").write_text(builder_raw, encoding="utf-8")
                    raise RuntimeError(f"Builder patch failed `{resolved_test_cmd}` after retries: {err_summary}")

                diff_res = self._sandbox_exec("ztf-builder", ["git", "diff"], workdir="/sandbox/work/repo")
                if diff_res.returncode != 0 or not diff_res.stdout.strip():
                    raise RuntimeError(f"Builder produced empty git diff: {diff_res.combined}")
                patch_diff = diff_res.stdout
                (artifact_dir / "02_candidate.patch").write_text(patch_diff, encoding="utf-8")
                self._emit_audit_event(
                    audit_log, "builder", "ztf-builder", "INFO", "Air-Gapped Build + Tests",
                    resolved_test_cmd, 0, f"Emitted 02_candidate.patch ({len(updates)} file(s))",
                )

                # Stage 4: ztf-verifier (air-gapped + independent AST/tests)
                verify_stage = staging / "verify_stage"
                verify_stage.mkdir(parents=True, exist_ok=True)
                verify_repo = verify_stage / "repo"
                copy_repo_snapshot(repo, verify_repo)
                verifier_script = Path(__file__).resolve().parent / "verifier_ast.py"

                self._sandbox_exec("ztf-verifier", ["rm", "-rf", "/sandbox/verify_tmp/repo"])
                self._sandbox_upload("ztf-verifier", verify_repo, "/sandbox/verify_tmp")
                self._sandbox_upload("ztf-verifier", artifact_dir / "02_candidate.patch", "/sandbox/verify_tmp/candidate.patch")
                self._sandbox_upload("ztf-verifier", verifier_script, "/sandbox/verify_tmp/verifier_ast.py")

                patch_apply = self._sandbox_exec(
                    "ztf-verifier",
                    ["patch", "-p1", "-i", "/sandbox/verify_tmp/candidate.patch"],
                    workdir="/sandbox/verify_tmp/repo",
                )
                if patch_apply.returncode != 0:
                    raise RuntimeError(f"Failed applying patch inside ztf-verifier: {patch_apply.combined}")

                ver_res = self._sandbox_exec(
                    "ztf-verifier",
                    [
                        "python3",
                        "/sandbox/verify_tmp/verifier_ast.py",
                        "/sandbox/verify_tmp/repo",
                        "/sandbox/verify_tmp/candidate.patch",
                        "/sandbox/verify_tmp/report.json",
                        "--test-cmd",
                        resolved_test_cmd,
                        "--changed-files",
                        ",".join(updates.keys()),
                    ],
                )
                self._sandbox_download(
                    "ztf-verifier",
                    "/sandbox/verify_tmp/report.json",
                    artifact_dir / "03_verification_report.json",
                )
                report_data = json.loads((artifact_dir / "03_verification_report.json").read_text(encoding="utf-8"))

                verifier_prompt = (
                    "You are the ZTF-Claw Independent Verifier agent. Review the candidate diff and AST/test report. "
                    'Output ONLY JSON: {"approved": true|false, "note": "one sentence"}.\n\n'
                    f"Diff:\n{patch_diff}\n\nReport:\n{json.dumps(report_data, indent=2)}"
                )
                verifier_raw = self._invoke_openclaw_agent("verifier", verifier_prompt, session_id=f"{run_id}-verifier")
                try:
                    verifier_review = extract_json_object(verifier_raw)
                except (ValueError, json.JSONDecodeError):
                    verifier_review = {"approved": report_data["verdict"] == "PASS", "note": verifier_raw[:240]}
                report_data["agent_review"] = verifier_review
                (artifact_dir / "03_verification_report.json").write_text(
                    json.dumps(report_data, indent=2) + "\n", encoding="utf-8"
                )
                self._emit_audit_event(
                    audit_log, "verifier", "ztf-verifier",
                    report_data["verdict"], "AST Taint + Tests + OpenClaw (verifier)",
                    f"verifier_ast.py --test-cmd '{resolved_test_cmd}'", ver_res.returncode,
                    f"tests_passed={report_data['tests_passed']} critical={report_data['critical_findings']}",
                )
                if report_data["verdict"] != "PASS" or not verifier_review.get("approved", True):
                    raise RuntimeError(f"Verifier rejected patch: {json.dumps(report_data)}")

                # Stage 4b: Formal openshell-prover Gate across ALL 5 sandboxes
                prover_receipt = self._run_prover_gate(artifact_dir, audit_log)
                prover_ok = bool(prover_receipt.get("all_within_boundary"))
                if not prover_ok:
                    raise RuntimeError("Formal openshell-prover gate failed; halting before ztf-gatekeeper")

                # Stage 5: ztf-gatekeeper
                gk_env_stdout = self._run_gatekeeper_env_audit(artifact_dir, audit_log)

                gk_prompt = (
                    "You are the ZTF-Claw Gatekeeper agent. Output ONLY JSON with keys `title`, `body`, and `branch` "
                    f"(branch MUST start with `fix-`) summarizing this verified fix:\n{triage_spec['summary']}"
                )
                gk_raw = self._invoke_openclaw_agent("gatekeeper", gk_prompt, session_id=f"{run_id}-gatekeeper")
                try:
                    gk_meta = extract_json_object(gk_raw)
                except (ValueError, json.JSONDecodeError):
                    gk_meta = {}
                pr_branch = sanitize_branch_name(str(gk_meta.get("branch", branch_name)), fallback_suffix=short_id)
                branch_suffix = f"-{short_id}"
                if not pr_branch.endswith(branch_suffix):
                    pr_branch = f"{pr_branch[: 64 - len(branch_suffix)].rstrip('-/')}{branch_suffix}"
                pr_title = _strip_shell_metachars(str(gk_meta.get("title", triage_spec["summary"])))[:120]
                pr_body = str(gk_meta.get("body", f"Verified by ZTF-Claw (`openshell-prover`: 5/5 within_boundary).\n\nPatch SHA-256: `{_sha256_text(patch_diff)}`"))

                release_bundle = {
                    "run_id": run_id,
                    "repo_path": str(repo),
                    "github_repo": github_repo,
                    "base_branch": base_branch,
                    "head_branch": pr_branch,
                    "title": pr_title,
                    "body": pr_body,
                    "patch_sha256": _sha256_text(patch_diff),
                    "verification_verdict": report_data["verdict"],
                    "prover_all_within_boundary": prover_ok,
                    "publish_pr": publish_pr,
                }
                (artifact_dir / "04_release_bundle.json").write_text(
                    json.dumps(release_bundle, indent=2) + "\n", encoding="utf-8"
                )

                if publish_pr:
                    if not github_repo:
                        raise ValueError("--publish-pr requires --github-repo <owner/repo>")
                    if "openshell:resolve:env:" not in gk_env_stdout:
                        raise RuntimeError("ztf-github credential handle missing from ztf-gatekeeper; export GITHUB_TOKEN and re-run setup")

                    api_base = f"https://api.github.com/repos/{github_repo}"
                    ref_data = self._gatekeeper_github_request(
                        "GET", f"{api_base}/git/ref/heads/{base_branch}", staging
                    )
                    base_commit_sha = str(ref_data["object"]["sha"])

                    base_commit_data = self._gatekeeper_github_request(
                        "GET", f"{api_base}/git/commits/{base_commit_sha}", staging
                    )
                    base_tree_sha = str(base_commit_data["tree"]["sha"])

                    tree_entries: list[dict[str, str]] = []
                    for rel_path, new_text in updates.items():
                        blob_data = self._gatekeeper_github_request(
                            "POST",
                            f"{api_base}/git/blobs",
                            staging,
                            {"content": new_text, "encoding": "utf-8"},
                        )
                        tree_entries.append(
                            {
                                "path": rel_path,
                                "mode": "100644",
                                "type": "blob",
                                "sha": str(blob_data["sha"]),
                            }
                        )

                    new_tree_data = self._gatekeeper_github_request(
                        "POST",
                        f"{api_base}/git/trees",
                        staging,
                        {"base_tree": base_tree_sha, "tree": tree_entries},
                    )
                    new_tree_sha = str(new_tree_data["sha"])

                    new_commit_data = self._gatekeeper_github_request(
                        "POST",
                        f"{api_base}/git/commits",
                        staging,
                        {"message": pr_title, "tree": new_tree_sha, "parents": [base_commit_sha]},
                    )
                    new_commit_sha = str(new_commit_data["sha"])

                    self._gatekeeper_github_request(
                        "POST",
                        f"{api_base}/git/refs",
                        staging,
                        {"ref": f"refs/heads/{pr_branch}", "sha": new_commit_sha},
                    )
                    self._emit_audit_event(
                        audit_log, "gatekeeper", "ztf-gatekeeper", "ALLOWED", "OpenShell L7 + Provider Proxy",
                        f"POST {api_base}/git/refs", 0, f"Created remote branch refs/heads/{pr_branch} ({new_commit_sha[:8]})",
                    )

                    pulls_url = f"{api_base}/pulls"
                    pr_receipt = self._gatekeeper_github_request(
                        "POST",
                        pulls_url,
                        staging,
                        {"title": pr_title, "body": pr_body, "head": pr_branch, "base": base_branch},
                    )
                    pr_url = str(pr_receipt.get("html_url", ""))
                    (artifact_dir / "04_pr_receipt.json").write_text(
                        json.dumps(pr_receipt, indent=2) + "\n", encoding="utf-8"
                    )
                    self._emit_audit_event(
                        audit_log, "gatekeeper", "ztf-gatekeeper", "ALLOWED", "OpenShell L7 + Provider Proxy",
                        f"POST {pulls_url}", 0, f"Created PR: {pr_url}",
                    )
                else:
                    self._emit_audit_event(
                        audit_log, "gatekeeper", "ztf-gatekeeper", "PASS", "Gatekeeper Release Bundle",
                        "04_release_bundle.json", 0, f"Verified bundle ready for branch {pr_branch} (dry publish)",
                    )

                self.ledger.finish_run(run_id, "COMPLETED", prover_ok=prover_ok, pr_url=pr_url)
                return artifact_dir
            finally:
                shutil.rmtree(staging, ignore_errors=True)
        except Exception as exc:
            self._emit_audit_event(
                audit_log, "orchestrator", "host", "HALTED", "Airlock Gate",
                "pipeline", 1, str(exc),
            )
            self.ledger.finish_run(run_id, "HALTED", prover_ok=prover_ok, pr_url=pr_url)
            raise


def main(argv: list[str] | None = None) -> int:
    ztf_root = Path(__file__).resolve().parents[3]
    parser = argparse.ArgumentParser(description="Run ZTF-Claw 5-agent on-demand Zero-Trust Software Factory")
    parser.add_argument("--ztf-root", default=str(ztf_root))
    parser.add_argument("--repo", required=True, help="Path to real local Git repository")
    parser.add_argument("--task", default=None, help="Task description")
    parser.add_argument("--github-repo", default=None, help="Optional GitHub repo (owner/repo)")
    parser.add_argument("--issue", type=int, default=None, help="Optional GitHub issue number")
    parser.add_argument("--test-cmd", default=None, help="Optional test command override")
    parser.add_argument("--target-files", default=None, help="Optional comma-separated target files")
    parser.add_argument("--publish-pr", action="store_true", help="Publish PR to GitHub via ztf-gatekeeper")
    parser.add_argument("--base-branch", default="main")
    parser.add_argument("--mode", choices=["auto", "change", "analysis"], default="auto", help="Pipeline task mode")
    parser.add_argument("--agent-timeout", type=int, default=180)
    args = parser.parse_args(argv)

    targets = [s.strip() for s in args.target_files.split(",") if s.strip()] if args.target_files else None
    orch = ZtfOnDemandOrchestrator(ztf_root=Path(args.ztf_root), agent_timeout=args.agent_timeout)
    try:
        out_dir = orch.run_pipeline(
            repo_path=Path(args.repo),
            task=args.task,
            github_repo=args.github_repo,
            issue_number=args.issue,
            test_cmd=args.test_cmd,
            target_files=targets,
            publish_pr=args.publish_pr,
            base_branch=args.base_branch,
            mode=args.mode,
        )
        print(f"ZTF-Claw pipeline succeeded. Artifacts: {out_dir}")
        pr_receipt_path = out_dir / "04_pr_receipt.json"
        if pr_receipt_path.exists():
            pr_data = json.loads(pr_receipt_path.read_text(encoding="utf-8"))
            if pr_data.get("html_url"):
                print(f"PR URL: {pr_data['html_url']}")
        report_path = out_dir / "02_analysis_report.md"
        if report_path.exists():
            print("\n" + "=" * 72)
            print(report_path.read_text(encoding="utf-8").rstrip())
            print("=" * 72)
        return 0
    finally:
        orch.ledger.close()


if __name__ == "__main__":
    raise SystemExit(main())
