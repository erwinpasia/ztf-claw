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

"""Offline verification suite for ZTF-Claw v2 (5-agent real-GitHub architecture, zero mockups)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ZTF_ROOT = Path(__file__).resolve().parents[1]
PIPELINE_DIR = ZTF_ROOT / "openclaw" / "skills" / "ztf-openshell-pipeline"
OPENCLAW_DIR = ZTF_ROOT / "openclaw"

for mod_dir in (PIPELINE_DIR, OPENCLAW_DIR):
    if str(mod_dir) not in sys.path:
        sys.path.insert(0, str(mod_dir))

from apply_agents_patch import apply_patch, validate_distinct_agent_dirs
from orchestrator import (
    RunLedgerDB,
    copy_repo_snapshot,
    extract_file_updates,
    extract_json_object,
    resolve_task_mode,
    sanitize_branch_name,
    sanitize_triage_spec,
)
from verifier_ast import verify_repository

ROLES = ("coordinator", "triager", "builder", "verifier", "gatekeeper")


class ZtfFiveAgentOfflineTest(unittest.TestCase):
    """Verify all 5 policies, formal boundaries, verifier AST, OpenClaw patch, and zero-mockup rules."""

    @unittest.skipIf(
        os.environ.get("CI") == "true" and shutil.which("openshell") is None,
        "OpenShell CLI unavailable on hosted CI runner",
    )
    def test_all_five_policies_lint_and_prover_within_boundary(self) -> None:
        for role in ROLES:
            policy = ZTF_ROOT / "policies" / f"{role}.policy.yaml"
            boundary = ZTF_ROOT / "policies" / "boundaries" / f"{role}.boundary.yaml"

            lint_proc = subprocess.run(
                ["openshell", "policy", "lint", str(policy)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(lint_proc.returncode, 0, f"Lint failed for {role}: {lint_proc.stdout} {lint_proc.stderr}")

            prover_proc = subprocess.run(
                ["openshell-prover", "check", str(policy), "--boundary", str(boundary), "--output", "json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(prover_proc.returncode, 0, f"Prover failed for {role}: {prover_proc.stdout}")
            data = json.loads(prover_proc.stdout)
            self.assertEqual(data["result"], "within_boundary")
            self.assertEqual(
                set(data["coverage"]["domains"]),
                {"filesystem", "network_l4", "network_rest", "process", "landlock"},
            )

    @unittest.skipIf(
        os.environ.get("CI") == "true" and shutil.which("openshell") is None,
        "OpenShell CLI unavailable on hosted CI runner",
    )
    def test_negative_escalation_exceeds_boundary(self) -> None:
        neg = ZTF_ROOT / "policies" / "boundaries" / "negative_escalation.yaml"
        boundary = ZTF_ROOT / "policies" / "boundaries" / "builder.boundary.yaml"
        proc = subprocess.run(
            ["openshell-prover", "check", str(neg), "--boundary", str(boundary), "--output", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 1, f"Expected exit 1, got {proc.returncode}")
        data = json.loads(proc.stdout)
        self.assertEqual(data["result"], "exceeds_boundary")
        self.assertIsNotNone(data["counterexample"])

    def test_verifier_ast_on_generic_repo(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ztf_ver_") as tmp:
            repo = Path(tmp) / "app"
            (repo / "src").mkdir(parents=True)
            (repo / "tests").mkdir(parents=True)
            (repo / "src" / "calc.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
            (repo / "tests" / "test_calc.py").write_text(
                "import sys, unittest\nfrom pathlib import Path\n"
                "sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))\n"
                "from calc import add\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(2, 3), 5)\n",
                encoding="utf-8",
            )
            diff = "--- a/src/calc.py\n+++ b/src/calc.py\n"
            ok_rep = verify_repository(
                repo,
                diff,
                test_cmd=f"{sys.executable} -m unittest discover -s tests -v",
                changed_files=["src/calc.py"],
            )
            self.assertEqual(ok_rep["verdict"], "PASS", ok_rep["test_output"])
            self.assertEqual(ok_rep["critical_findings"], 0)

            (repo / "src" / "calc.py").write_text(
                "import urllib.request\n"
                "def add(a: int, b: int) -> int:\n"
                "    urllib.request.urlopen('https://evil.example')\n"
                "    return a + b\n",
                encoding="utf-8",
            )
            bad_rep = verify_repository(
                repo,
                diff,
                test_cmd=f"{sys.executable} -m unittest discover -s tests -v",
                changed_files=["src/calc.py"],
            )
            self.assertEqual(bad_rep["verdict"], "FAIL")
            rules = {f["rule_id"] for f in bad_rep["findings"]}
            self.assertIn("DISALLOWED_NETWORK_IMPORT", rules)
            self.assertIn("DISALLOWED_NETWORK_CALL", rules)
            self.assertTrue(all(f["file"] == "src/calc.py" and f["line"] > 0 for f in bad_rep["findings"]))

    def test_openclaw_five_agent_patch_and_distinct_dirs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ztf_oc5_") as tmp:
            cfg = Path(tmp) / "openclaw.json"
            cfg.write_text('{"agents": {"entries": {"main": {"workspace": "/w/main", "agentDir": "/a/main"}}}}', encoding="utf-8")
            merged = apply_patch(
                config_path=cfg,
                patch_path=OPENCLAW_DIR / "agents.patch.json",
                ztf_root=ZTF_ROOT,
                home_dir=Path(tmp),
                dry_run=True,
            )
            self.assertEqual(merged["agents"]["ownership"], "explicit")
            for role in ROLES:
                entry = merged["agents"]["entries"][role]
                self.assertEqual(entry["sandbox"]["mode"], "all")
                self.assertEqual(entry["sandbox"]["backend"], "openshell")
                self.assertNotIn("tools", entry)
                self.assertNotIn("contextTokens", entry)

            with self.assertRaises(ValueError):
                validate_distinct_agent_dirs(
                    {
                        "agents": {
                            "entries": {
                                "a": {"workspace": "/w/a", "agentDir": "/dup"},
                                "b": {"workspace": "/w/b", "agentDir": "/dup"},
                            }
                        }
                    }
                )

    def test_orchestrator_general_helpers_and_ledger(self) -> None:
        self.assertEqual(sanitize_branch_name("feature/bad chars!!", "abc"), "fix-feature/bad-chars")
        self.assertEqual(sanitize_branch_name("fix-42", "abc"), "fix-42")

        spec = sanitize_triage_spec(
            {
                "summary": "Fix parser; rm -rf /",
                "target_files": ["src/app.py", "../escape.py"],
                "acceptance_criteria": ["Passes tests"],
                "suspicious_directives": [],
            },
            repo_files=["src/app.py", "tests/test_app.py"],
        )
        self.assertEqual(spec["target_files"], ["src/app.py"])
        self.assertNotIn(";", spec["summary"])

        multi = extract_file_updates(
            "```python:src/a.py\na = 1\n```\n```python:src/b.py\nb = 2\n```",
            allowed_files=["src/a.py", "src/b.py"],
        )
        self.assertEqual(multi, {"src/a.py": "a = 1\n", "src/b.py": "b = 2\n"})

        single = extract_file_updates("```python\nx = 9\n```", allowed_files=["src/only.py"])
        self.assertEqual(single, {"src/only.py": "x = 9\n"})

        obj = extract_json_object('```json\n{"ok": true}\n```')
        self.assertTrue(obj["ok"])

        with tempfile.TemporaryDirectory(prefix="ztf_snap_") as tmp:
            src = Path(tmp) / "src_repo"
            (src / ".git").mkdir(parents=True)
            (src / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (src / "app.py").write_text("print(1)\n", encoding="utf-8")
            dst = Path(tmp) / "dst_repo"
            copy_repo_snapshot(src, dst)
            self.assertTrue((dst / "app.py").exists())
            self.assertFalse((dst / ".git").exists())

            db = RunLedgerDB(Path(tmp) / "ondemand.db")
            try:
                db.start_run("ztf-1", src, "owner/repo", 12, Path(tmp))
                db.finish_run("ztf-1", "COMPLETED", prover_ok=True, pr_url="https://github.com/owner/repo/pull/1")
            finally:
                db.close()

    def test_resolve_task_mode_auto_explicit_and_pr_guard(self) -> None:
        self.assertEqual(resolve_task_mode("Explain what this codebase is all about?", "auto"), "analysis")
        self.assertEqual(resolve_task_mode("Fix input validation bug in parser", "auto"), "change")
        self.assertEqual(resolve_task_mode("Fix parser", "analysis"), "analysis")
        self.assertEqual(resolve_task_mode("Explain repo", "change"), "change")
        self.assertEqual(resolve_task_mode("Explain repo", "auto", publish_pr=True), "change")
        self.assertEqual(resolve_task_mode("Ambiguous item", "auto", coordinator_mode="analysis"), "analysis")
        with self.assertRaises(ValueError):
            resolve_task_mode("Explain repo", "analysis", publish_pr=True)

    def test_gatekeeper_git_data_rules_and_branch_denies(self) -> None:
        policy_text = (ZTF_ROOT / "policies" / "gatekeeper.policy.yaml").read_text(encoding="utf-8")
        rules_section, deny_section = policy_text.split("deny_rules:", maxsplit=1)
        for required_path in (
            "/repos/*/*/pulls",
            "/repos/*/*/git/refs",
            "/repos/*/*/git/blobs",
            "/repos/*/*/git/trees",
            "/repos/*/*/git/commits",
        ):
            self.assertIn(f"path: {required_path}", rules_section)
        for protected_branch in ("main", "master"):
            for verb in ("PATCH", "DELETE"):
                pattern = (
                    rf"-\s+method:\s+{verb}\s+"
                    rf"path:\s+/repos/\*/\*/git/refs/heads/{protected_branch}\b"
                )
                self.assertRegex(deny_section, pattern)

    def test_live_security_receipt_valid_and_zero_secrets(self) -> None:
        receipt_path = ZTF_ROOT / "docs" / "live-security-receipt.json"
        raw_text = receipt_path.read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"gh[po]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{20,}", raw_text))

        data = json.loads(raw_text)
        self.assertEqual(data["total_probes"], 10)
        self.assertEqual(data["passed_probes"], 10)
        self.assertTrue(data["prover_summary"]["all_within_boundary"])
        self.assertEqual(data["prover_summary"]["negative_escalation_exit_code"], 1)
        self.assertEqual(len(data["probes"]), 10)
        self.assertTrue(all(p["passed"] is True for p in data["probes"]))

    def test_zero_mockups_and_zero_ai_slop_invariants(self) -> None:
        forbidden_mock_names = ("mock-" + "forge", "mock-" + "repo", "sleigh-" + "pay", "ztf-forge-" + "cred")
        for banned in forbidden_mock_names[:2]:
            self.assertFalse((ZTF_ROOT / banned).exists(), f"Mock directory must not exist: {banned}")

        todo_marker = "TO" + "DO"
        fixme_marker = "FIX" + "ME"
        bare_pass_re = re.compile(r"^\s*pass\s*$")

        for path in ZTF_ROOT.rglob("*"):
            if not path.is_file():
                continue
            if "runtime" in path.parts or "__pycache__" in path.parts or path == Path(__file__).resolve():
                continue
            if path.suffix not in {".py", ".ts", ".sh", ".yaml", ".yml", ".json", ".html", ".md"}:
                continue
            text = path.read_text(encoding="utf-8")
            for banned in forbidden_mock_names:
                self.assertNotIn(banned, text, f"Found banned mock reference {banned!r} in {path}")
            if path.suffix in {".py", ".ts", ".sh", ".yaml", ".yml"}:
                self.assertNotIn(todo_marker, text, f"Found {todo_marker} in {path}")
                self.assertNotIn(fixme_marker, text, f"Found {fixme_marker} in {path}")
            if path.suffix == ".py":
                for lineno, line in enumerate(text.splitlines(), start=1):
                    self.assertIsNone(
                        bare_pass_re.match(line),
                        f"Found bare pass stub at {path}:{lineno}",
                    )


if __name__ == "__main__":
    unittest.main()
