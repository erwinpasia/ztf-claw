---
name: ztf-openshell-pipeline
description: Run the 5-agent On-Demand Zero-Trust Autonomous Software Factory (ZTF-Claw) across real Git repositories and GitHub using OpenClaw and NVIDIA OpenShell v0.1.12.
---

# ZTF-Claw 5-Agent On-Demand Pipeline Skill

Use this skill when the user asks to analyze, fix, verify, or prepare a Pull Request for **any real local Git repository or GitHub issue** using the 5-agent Zero-Trust Software Factory (`coordinator`, `triager`, `builder`, `verifier`, `gatekeeper`).

## Prerequisites

1. Register all 5 OpenClaw agents with OpenShell sandboxing (`sandbox.mode: "all"`, `backend: "openshell"`):
   ```bash
   python3 openclaw/apply_agents_patch.py
   openclaw gateway restart
   ```
2. Provision the 5 OpenShell sandboxes (`ztf-coordinator`, `ztf-triager`, `ztf-builder`, `ztf-verifier`, `ztf-gatekeeper`):
   ```bash
   ./scripts/01_setup_sandboxes.sh
   ./scripts/02_verify_security_gates.sh
   ```
   To enable real GitHub PR publishing via `ztf-gatekeeper`, export `GITHUB_TOKEN` in your shell before running `01_setup_sandboxes.sh` (the token is stored in OpenShell's credential provider and never placed raw inside sandbox `env`).

## Run On-Demand

```bash
./scripts/03_run_ondemand.sh \
  --repo /path/to/real/git/repo \
  --task "Fix edge case in parser module" \
  [--github-repo owner/repo --issue 12] \
  [--test-cmd "pytest -q"] \
  [--publish-pr]
```

## 5-Agent Architecture

1. **`coordinator` (`ztf-coordinator`)**: Air-gapped intake planner (`00_coordinator_plan.json`).
2. **`triager` (`ztf-triager`)**: Read-only `GET https://api.github.com/repos/...` issue analyst (`01_triage_spec.json`).
3. **`builder` (`ztf-builder`)**: Air-gapped code builder running inside `/sandbox/work/repo`, executing real tests and emitting `02_candidate.patch`.
4. **`verifier` (`ztf-verifier`)**: Air-gapped independent AST taint + test auditor + `nemotron-3-nano:4b` reviewer (`03_verification_report.json`).
5. **Formal Prover Gate (`openshell-prover`)**: Verifies all 5 live base policies remain `within_boundary` (`03b_prover_receipt.json`) before unlocking `gatekeeper`.
6. **`gatekeeper` (`ztf-gatekeeper`)**: Emits `04_release_bundle.json`, and when `--publish-pr` is passed, submits a real PR to GitHub via `POST /repos/<owner>/<repo>/pulls` using gateway-injected `GITHUB_TOKEN` (`04_pr_receipt.json`).
