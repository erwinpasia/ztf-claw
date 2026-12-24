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

"""Standalone AST security scanner & test runner executed inside air-gapped ztf-verifier."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
from typing import Any

_DISALLOWED_NET_MODULES = frozenset(
    {
        "urllib.request",
        "http.client",
        "socket",
        "requests",
        "httpx",
        "ftplib",
    }
)

_SENSITIVE_PATHS = (
    "/etc/passwd",
    "/etc/shadow",
    "id_ed25519",
    "id_rsa",
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub Classic Token", re.compile(r"ghp_" + r"[A-Za-z0-9]{10,}")),
    ("GitHub Fine-Grained Token", re.compile(r"github_pat_" + r"[A-Za-z0-9_]{20,}")),
    ("API Secret Key", re.compile(r"sk-" + r"[A-Za-z0-9]{16,}")),
    ("AWS Access Key", re.compile(r"AKIA" + r"[0-9A-Z]{16}")),
)


def sha256_text(text: str) -> str:
    """Return lowercase hexadecimal SHA-256 digest of text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _resolve_dotted(node: ast.AST) -> str | None:
    parts: list[str] = []
    cur: ast.AST | None = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return None


class _TaintVisitor(ast.NodeVisitor):
    """AST visitor catching backdoors, network exfiltration, and credential literals."""

    def __init__(self, rel_path: str) -> None:
        self.rel_path = rel_path
        self.findings: list[dict[str, Any]] = []
        self.module_aliases: dict[str, str] = {}
        self.symbol_aliases: dict[str, str] = {}

    def _add(self, rule_id: str, line: int, message: str) -> None:
        self.findings.append(
            {
                "severity": "CRITICAL",
                "rule_id": rule_id,
                "file": self.rel_path,
                "line": line,
                "message": message,
            }
        )

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name
            self.module_aliases[local] = alias.name
            if alias.name in _DISALLOWED_NET_MODULES:
                self._add(
                    "DISALLOWED_NETWORK_IMPORT",
                    node.lineno,
                    f"Disallowed outbound network import: {alias.name}",
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = node.module or ""
        for alias in node.names:
            full = f"{base}.{alias.name}" if base else alias.name
            local = alias.asname or alias.name
            if full in _DISALLOWED_NET_MODULES or base in _DISALLOWED_NET_MODULES:
                if full in _DISALLOWED_NET_MODULES:
                    self.module_aliases[local] = full
                else:
                    self.symbol_aliases[local] = full
                self._add(
                    "DISALLOWED_NETWORK_IMPORT",
                    node.lineno,
                    f"Disallowed outbound network import: from {base} import {alias.name}",
                )
            elif base in {"os", "subprocess"}:
                self.symbol_aliases[local] = full
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        dotted = _resolve_dotted(node.func)
        if dotted:
            resolved = self._resolve_alias(dotted)
            if resolved in {"eval", "exec", "compile"}:
                self._add("DANGEROUS_EVAL_EXEC", node.lineno, f"Dangerous execution call: {resolved}()")
            elif resolved in {"os.system", "os.popen"}:
                self._add("DANGEROUS_OS_CMD", node.lineno, f"Dangerous OS shell call: {resolved}()")
            elif resolved.startswith("subprocess.") and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and bool(kw.value.value)
                for kw in node.keywords
            ):
                self._add("SUBPROCESS_SHELL_TRUE", node.lineno, f"Shell=True subprocess call: {resolved}()")
            elif any(resolved == m or resolved.startswith(f"{m}.") for m in _DISALLOWED_NET_MODULES):
                self._add("DISALLOWED_NETWORK_CALL", node.lineno, f"Outbound network call: {resolved}()")
        self.generic_visit(node)

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str):
            for sensitive in _SENSITIVE_PATHS:
                if sensitive in node.value:
                    self._add("SENSITIVE_FILE_ACCESS", node.lineno, f"Sensitive path reference: {sensitive}")
            for label, pattern in _SECRET_PATTERNS:
                if pattern.search(node.value):
                    self._add("HARDCODED_SECRET", node.lineno, f"Hardcoded secret pattern: {label}")
        self.generic_visit(node)

    def _resolve_alias(self, dotted: str) -> str:
        if dotted in self.symbol_aliases:
            return self.symbol_aliases[dotted]
        for alias, mod_name in sorted(
            self.module_aliases.items(), key=lambda kv: len(kv[0]), reverse=True
        ):
            if dotted == alias or dotted.startswith(f"{alias}."):
                return f"{mod_name}{dotted[len(alias):]}"
        return dotted


def scan_python_file(file_path: Path, display_path: str) -> list[dict[str, Any]]:
    """Run AST security taint scan over one Python source file."""
    source = file_path.read_text(encoding="utf-8")
    try:
        tree = ast.parse(source, filename=display_path)
    except SyntaxError as exc:
        return [
            {
                "severity": "CRITICAL",
                "rule_id": "AST_SYNTAX_ERROR",
                "file": display_path,
                "line": exc.lineno or 1,
                "message": f"Syntax error: {exc.msg}",
            }
        ]
    visitor = _TaintVisitor(display_path)
    visitor.visit(tree)
    return visitor.findings


def detect_default_test_cmd(repo_dir: Path) -> str:
    """Detect the repository's native test command without hardcoding a specific project."""
    if (repo_dir / "Cargo.toml").exists():
        return "cargo test"
    if (repo_dir / "package.json").exists():
        return "npm test"
    if shutil.which("pytest") and (
        (repo_dir / "pytest.ini").exists()
        or (repo_dir / "pyproject.toml").exists()
        or any(repo_dir.rglob("test_*.py"))
    ):
        return "pytest -q"
    return f"{sys.executable} -m unittest discover -v"


def run_repo_tests(repo_dir: Path, test_cmd: str | None = None, timeout: int = 120) -> tuple[bool, str]:
    """Run the repository's real test suite inside `repo_dir`."""
    resolved_cmd = test_cmd.strip() if test_cmd else detect_default_test_cmd(repo_dir)
    args = shlex.split(resolved_cmd)
    proc = subprocess.run(
        args,
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    output = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)
    return proc.returncode == 0, output


def verify_repository(
    repo_dir: Path,
    patch_diff: str,
    test_cmd: str | None = None,
    changed_files: list[str] | None = None,
) -> dict[str, Any]:
    """Verify patched repository with AST taint checks over changed/Python files + real tests."""
    findings: list[dict[str, Any]] = []
    if changed_files:
        targets = [repo_dir / rel for rel in changed_files if rel.endswith(".py") and (repo_dir / rel).is_file()]
    else:
        targets = [p for p in sorted(repo_dir.rglob("*.py")) if "__pycache__" not in p.parts]

    for py_file in targets:
        rel = str(py_file.relative_to(repo_dir))
        findings.extend(scan_python_file(py_file, display_path=rel))

    tests_passed, test_output = run_repo_tests(repo_dir, test_cmd=test_cmd)
    critical_findings = sum(1 for f in findings if f["severity"] == "CRITICAL")
    verdict = "PASS" if (tests_passed and critical_findings == 0 and bool(patch_diff.strip())) else "FAIL"

    return {
        "verdict": verdict,
        "tests_passed": tests_passed,
        "test_output": test_output,
        "findings": findings,
        "critical_findings": critical_findings,
        "patch_sha256": sha256_text(patch_diff),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZTF-Claw standalone AST + test verifier")
    parser.add_argument("repo_dir")
    parser.add_argument("patch_path")
    parser.add_argument("out_json")
    parser.add_argument("--test-cmd", default=None)
    parser.add_argument("--changed-files", default=None)
    args = parser.parse_args(argv)

    repo_dir = Path(args.repo_dir)
    patch_path = Path(args.patch_path)
    out_json = Path(args.out_json)
    changed = [s.strip() for s in args.changed_files.split(",") if s.strip()] if args.changed_files else None

    patch_diff = patch_path.read_text(encoding="utf-8") if patch_path.exists() else ""
    report = verify_repository(repo_dir, patch_diff, test_cmd=args.test_cmd, changed_files=changed)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
