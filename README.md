# ZTF-Claw: Software Factory with 5-Agents on OpenClaw + NVIDIA OpenShell Sandbox

[![ZTF-Claw Verification CI](.github/workflows/ci.yml)](.github/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

**Tracks:** *A Clawmas Miracle* + *North Pole Security: Best Implementation of NVIDIA OpenShell* (DEV.to OpenClaw Challenge: Round 2)

**ZTF-Claw** is an on-demand 5-agent software engineering factory orchestrated by **OpenClaw `2026.12.17`**, compartmentalized at the Linux kernel and L4/L7 proxy layers by **NVIDIA OpenShell `v0.1.12`**, formally verified across all 5 sandboxes by **`openshell-prover`**, running **100% locally on Ollama (`qwen3.5:4b` + NVIDIA `nemotron-3-nano:4b`)**, and streamed in real time through an **OCSF v1.8.0 Split-Screen Mission Control Dashboard**.

> **[Verified Live Receipts Index](docs/RECEIPTS.md)** · **[10/10 Live Security Receipt](docs/live-security-receipt.json)** · **[Live Zero-Secret PR #10 (`nz-ainapp-firewall-oss-sandbox`)](https://github.com/erwinpasia/nz-ainapp-firewall-oss-sandbox/pull/10)**

---

## 5-Agent Zero-Trust Architecture

![ZTF-Claw 5-Agent Zero-Trust Architecture](docs/assets/ztf-claw-architecture.svg)

### Non-Overlapping Capability Matrix

| # | Agent & Sandbox | Policy | Filesystem (Landlock `hard_requirement`) | Network (OPA L4 + L7) | Credentials |
|---|---|---|---|---|---|
| 1 | `coordinator` (`ztf-coordinator`) | [coordinator.policy.yaml](policies/coordinator.policy.yaml) | `/sandbox/verified_artifacts` RO, `/sandbox/out` RW | Air-gapped (`{}`) | None |
| 2 | `triager` (`ztf-triager`) | [triager.policy.yaml](policies/triager.policy.yaml) | `/sandbox/repo` RO, `/sandbox/out` RW | `GET https://api.github.com/zen` & `/repos/**` only (`POST` -> `403`) | None |
| 3 | `builder` (`ztf-builder`) | [builder.policy.yaml](policies/builder.policy.yaml) | `/sandbox/work` RW; `/usr` RO; `/etc/shadow` denied | Air-gapped (`{}`) | None |
| 4 | `verifier` (`ztf-verifier`) | [verifier.policy.yaml](policies/verifier.policy.yaml) | `/sandbox/repo` RO, `/sandbox/verify_tmp` RW | Air-gapped (`{}`) | None |
| 5 | `gatekeeper` (`ztf-gatekeeper`) | [gatekeeper.policy.yaml](policies/gatekeeper.policy.yaml) | `/sandbox/verified_artifacts` RO | `/usr/bin/curl` only: `GET /repos/**`, `POST /repos/*/*/git/{blobs,trees,commits,refs}` & `/pulls`; `PATCH`/`DELETE` on `main`/`master` -> `403` | Opaque `ztf-github` handle (`openshell:resolve:env:*`) only |

---

## Live 10-Probe Adversarial & Formal Proof Results (`make verify-gates`)

Recorded verbatim in [docs/live-security-receipt.json](docs/live-security-receipt.json):

| # | Probe | Enforcement Layer | Verified Result |
|---|---|---|---|
| 1 | `sandboxes_ready` | OpenShell Supervisor | All 5 sandboxes `Ready` |
| 2 | `airgap_egress_blocked` | OPA L4 Egress | `coordinator`, `builder`, `verifier` blocked from `api.github.com` |
| 3 | `landlock_usr_immutable` | Linux Kernel Landlock | `/usr/local/bin` write denied inside `builder` and `verifier` |
| 4 | `landlock_shadow_denied` | Kernel DAC + Landlock | `/etc/shadow` read denied inside `builder` and `verifier` |
| 5 | `zero_raw_credentials` | OpenShell Provider Proxy | `0` raw tokens across all 5 sandboxes; `gatekeeper` holds opaque handle only |
| 6 | `triager_l7_readonly` | OpenShell L7 Proxy | `GET /zen` allowed (`200`); `POST /zen` denied (`403`) |
| 7 | `gatekeeper_main_branch_denied` | OpenShell L7 `deny_rules` | `PATCH` (`403`) and `DELETE` (`403`) on `main` ref blocked |
| 8 | `binary_scoped_egress_enforced` | OpenShell Binary Scoping | `/usr/bin/curl` `200`; `/usr/bin/python3` blocked inside `ztf-gatekeeper` |
| 9 | `lateral_movement_blocked` | OPA L4 Network Isolation | `127.0.0.1:18789` and `169.254.169.254` unreachable |
| 10 | `openshell_prover_formal_gate` | `openshell-prover` | `5/5 within_boundary` (5 domains); `negative_escalation.yaml` `exceeds_boundary` (`exit 1`) |

---

## Verified Live Runs (Zero Mockups)

1. **Zero-Secret Code Hardening -> Live GitHub PR ([`erwinpasia/nz-ainapp-firewall-oss-sandbox#10`](https://github.com/erwinpasia/nz-ainapp-firewall-oss-sandbox/pull/10)):**
   * **Run ID:** `ztf-20261222T112109Z-1c3a8f` (**`2m11s`** end-to-end across all 5 sandboxes, `mode: "change"`)
   * **Verification & Formal Gate:** Independent AST taint scan ([verifier_ast.py](openclaw/skills/ztf-openshell-pipeline/verifier_ast.py)) + re-test (`verdict: "PASS"`, `critical_findings: 0`, `ALL_NORMALIZER_HARDENING_CHECKS_PASSED`) and `openshell-prover` `5/5 within_boundary`; `ztf-gatekeeper` created commit `038da19f` on branch `fix-ai-firewall-py-1c3a8f` -> `main` with zero raw secrets inside the sandbox.
   * **Receipts:** [pr10-pr-summary.json](docs/receipts/pr10-pr-summary.json) · [pr10-verification-report.json](docs/receipts/pr10-verification-report.json) · [pr10-prover-receipt.json](docs/receipts/pr10-prover-receipt.json) · [pr10-release-bundle.json](docs/receipts/pr10-release-bundle.json)
2. **Zero-Mutation Read-Only Codebase Analysis (`firstmate`):**
   * **Run ID:** `ztf-20261222T091720Z-0de578` (`mode: "analysis"`) — inspected 5 repository files inside air-gapped `ztf-builder` with `zero_mutations_verified: true`, `critical_findings: 0`, `verdict: "PASS"`, and `5/5 within_boundary`.

---

## Reproducible Setup & Usage

### 1. Run Offline Policy, Prover & Unit Verification

```bash
make test
```

### 2. Configure the 5 OpenClaw Agents & Provision OpenShell Sandboxes

```bash
python3 openclaw/apply_agents_patch.py
openclaw config validate
openclaw gateway restart

# Optional: export GITHUB_TOKEN in your shell to enable live GitHub commit + PR publishing
make setup
make verify-gates
```

### 3. Run On-Demand Over Any Real Git Repository

```bash
# Code-change + zero-secret GitHub PR creation (`change` mode)
make run \
  REPO=/path/to/your/git/repo \
  MODE=change \
  GITHUB_REPO=owner/repo \
  TASK="Fix input validation bug in parser" \
  PUBLISH_PR=1

# Read-only zero-mutation codebase Q&A / audit (`analysis` mode)
make run \
  REPO=/path/to/your/git/repo \
  MODE=analysis \
  TASK="Explain what this codebase is all about?"
```

### 4. Launch the Split-Screen Mission Control Dashboard

```bash
make dashboard
# Open http://127.0.0.1:3100 to trigger runs on-demand and inspect live OCSF v1.8.0 telemetry
```

---

## Model, Tooling & Pre-Existing Disclosures

* **Local LLMs (Ollama):** `ollama/qwen3.5:4b` (`coordinator`, `triager`, `builder`) and **`ollama/nemotron-3-nano:4b`** (`verifier`, `gatekeeper`).
* **Agent & Sandbox Runtimes:** OpenClaw `2026.12.17` (`@openclaw/openshell-sandbox`), NVIDIA OpenShell `v0.1.12` (`openshell`, `openshell-gateway`, `openshell-prover`), Docker `29.5.2`, Python `3.12`, Node `22.23.4` (`--experimental-strip-types`), GitHub REST API (`api.github.com`).
* **Pre-Existing Host Environment:** Ubuntu `24.04.4 LTS` (`6.17.0-1030-oem`) with Linux Landlock LSM enabled; zero API tokens, SSH keys, or personal data stored in this repository.
* **Author & License:** Copyright 2026 Erwin R. Pasia (`erwin@suosm.com`) | SU.OSM Systems (`suosm.com`) — [Apache License 2.0](LICENSE)
