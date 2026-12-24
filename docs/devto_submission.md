---
title: "Five OpenShell sandboxes, zero keys, proven within boundary: building ZTF-Claw on OpenClaw"
published: false
# cover_image: https://raw.githubusercontent.com/<YOUR_GITHUB_USER>/<YOUR_ZTF_CLAW_REPO>/main/docs/assets/ztf-claw-banner-1000x420.png
tags: openclawchallenge, openclaw, openshell, security
---

<!--
PRE-PUBLISH CHECKLIST (before setting published: true on DEV.to):
1. Push ztf-claw/ to a public GitHub repository and update `cover_image` and relative asset links to point to raw GitHub URLs if publishing externally.
2. Rotate `gateway.auth.token` in ~/.openclaw/openclaw.json before screen recording.
3. Embed your 90-second 1080p demo video following docs/demo_script_90s.md (and link your OpenClaw agent session if applicable).
4. Explicitly opt in to "North Pole Security: Best Implementation of NVIDIA OpenShell" in the DEV.to challenge submission form.
5. Complete and submit the mandatory NVIDIA OpenShell Feedback Survey before December 23, 2026 at 11:59 PM PST.
-->

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16) — Main Track: **A Clawmas Miracle** + Sponsor Award Opt-In: **North Pole Security: Best Implementation of NVIDIA OpenShell**.*

---

## The Engineering Dilemma: One Sandbox Is Still Too Much Blast Radius

Every autonomous coding setup runs into the same wall:
* **Strip shell access away** and the agent cannot run your test suite or verify its own fix.
* **Give one agent shell access, internet, and a `GITHUB_TOKEN`** and a single indirect prompt injection in an issue description or third-party file can dump credentials, pivot sideways to local services, or push directly to `main`.

Even putting everything inside **one** sandbox still leaves code execution and release credentials in the same room.

**ZTF-Claw** removes that shared blast radius. Orchestrated by **OpenClaw `2026.12.17`**, fenced at the kernel and L4/L7 proxy layers by **NVIDIA OpenShell `v0.1.12`**, formally verified at runtime by **`openshell-prover`**, and running **100% locally on Ollama (`qwen3.5:4b` + NVIDIA `nemotron-3-nano:4b`)**, ZTF-Claw splits software delivery across **five non-overlapping OpenShell sandboxes** — and refuses to execute release operations until all five live sandbox policies mathematically prove **`within_boundary`**.

---

## Architecture: 5 Compartmentalized OpenShell Sandboxes

![ZTF-Claw 5-Agent Zero-Trust Architecture](assets/ztf-claw-architecture.png)

No single sandbox in ZTF-Claw possesses both untrusted repository execution and GitHub write credentials. Sandboxes share **zero** writable mounts and **zero** inter-sandbox network sockets. Instead, the host airlock ([orchestrator.py](../openclaw/skills/ztf-openshell-pipeline/orchestrator.py) backed by a SQLite WAL ledger) passes sanitized JSON specs and immutable diffs from stage to stage:

| # | Agent & Sandbox | Model (RTX A3000 6 GB) | Filesystem (Landlock `hard_requirement`) | Network (OPA L4 + L7 Proxy) | Secrets Inside Sandbox |
|---|---|---|---|---|---|
| 1 | `coordinator` (`ztf-coordinator`) | `ollama/qwen3.5:4b` | `/sandbox/verified_artifacts` RO, `/sandbox/out` RW | **Air-gapped (`{}`)** | **None** |
| 2 | `triager` (`ztf-triager`) | `ollama/qwen3.5:4b` | `/sandbox/repo` RO, `/sandbox/out` RW | `GET /zen` & `GET /repos/**` (`POST` -> **`403`**) | **None** |
| 3 | `builder` (`ztf-builder`) | `ollama/qwen3.5:4b` | `/sandbox/work` RW; `/usr` RO; `/etc/shadow` denied | **Air-gapped (`{}`)** | **None** |
| 4 | `verifier` (`ztf-verifier`) | `ollama/nemotron-3-nano:4b` | `/sandbox/repo` RO, `/sandbox/verify_tmp` RW; `/usr` RO | **Air-gapped (`{}`)** | **None** |
| 5 | `gatekeeper` (`ztf-gatekeeper`) | `ollama/nemotron-3-nano:4b` | `/sandbox/verified_artifacts` RO (zero code execution) | **`/usr/bin/curl` only**: `GET /repos/**`, `POST /repos/*/*/git/{blobs,trees,commits,refs}`, `POST /pulls`; **`PATCH`/`DELETE` on `main`/`master` -> `403`** | **Opaque `openshell:resolve:env:*` handle only** (`ztf-github`) |

### Dual-Mode On-Demand Execution (`change` + `analysis`)
* **`change` mode (Real Code Fix / Hardening -> Live GitHub PR):** `ztf-builder` edits an isolated repo snapshot inside air-gapped `/sandbox/work` and runs the real test command; `ztf-verifier` applies the candidate diff to a fresh snapshot, runs Python AST taint analysis ([verifier_ast.py](../openclaw/skills/ztf-openshell-pipeline/verifier_ast.py)) + re-runs tests; **`openshell-prover`** verifies all 5 live policies; and `ztf-gatekeeper` creates blobs, tree, commit, branch, and Pull Request via `api.github.com` while holding zero raw credentials.
* **`analysis` mode (Zero-Mutation Codebase Q&A / Audit):** Automatically inferred for exploratory tasks (or forced via `MODE=analysis`), inspects up to 5 triaged files inside air-gapped `ztf-builder`, verifies `git status --porcelain` is clean (`zero_mutations_verified: true`), audits groundedness inside `ztf-verifier`, proves `5/5 within_boundary`, and seals a SHA-256 report bundle (`02_analysis_report.md`).

---

## Real End-to-End Live Runs (Zero Mockups)

1. **Zero-Secret Live GitHub PR on Public Target ([`erwinpasia/nz-ainapp-firewall-oss-sandbox#10`](https://github.com/erwinpasia/nz-ainapp-firewall-oss-sandbox/pull/10)):**
   * **Run ID:** `ztf-20261222T112109Z-1c3a8f` (**`2m11s`** end-to-end across all 5 sandboxes)
   * **Target:** `ai-firewall-py/normalizer.py` in `https://github.com/erwinpasia/nz-ainapp-firewall-oss-sandbox`
   * **Shipped Fix:** Applied `unicodedata.normalize('NFKC', text)` before homoglyph mapping, stripped bidi/invisible control characters (`U+2060`, `U+00AD`, `U+202A`–`U+202E`, `U+2066`–`U+2069`), preserved the Apache 2.0 header and homoglyph table, and added a pure-stdlib `NFKD` fallback when `unidecode` is unavailable.
   * **Archived Proof Receipts ([`docs/RECEIPTS.md`](RECEIPTS.md)):**
     * [pr10-verification-report.json](receipts/pr10-verification-report.json) — `verdict: "PASS"`, `tests_passed: true` (`ALL_NORMALIZER_HARDENING_CHECKS_PASSED`), `critical_findings: 0`
     * [pr10-prover-receipt.json](receipts/pr10-prover-receipt.json) — `all_within_boundary: true` (`5/5 within_boundary`)
     * [pr10-pr-summary.json](receipts/pr10-pr-summary.json) — Open PR `#10` (`fix-ai-firewall-py-1c3a8f`, commit `038da19f` -> `main`)
     * [pr10-release-bundle.json](receipts/pr10-release-bundle.json) — Signed SHA-256 release metadata (`publish_pr: true`)

2. **Zero-Mutation Read-Only Analysis Run (`firstmate`):**
   * **Run ID:** `ztf-20261222T091720Z-0de578` (`mode: "analysis"`) — inspected 5 repository files inside air-gapped `ztf-builder` with `zero_mutations_verified: true`, `critical_findings: 0`, `verdict: "PASS"`, and `5/5 within_boundary`.

### Demo Video Chapters (Matching `docs/demo_script_90s.md`)
* `0:00–0:15` — `openshell sandbox list` (`5/5 Ready`) + `make verify-gates` (**10/10** live probes passing)
* `0:15–0:35` — Triggering `erwinpasia/nz-ainapp-firewall-oss-sandbox` hardening run in Mission Control (`http://127.0.0.1:3100`) / CLI
* `0:35–0:60` — Live OCSF v1.8.0 (`class_uid` 4001/4002) telemetry stream across `coordinator` -> `triager` -> air-gapped `builder` (`ALL_NORMALIZER_HARDENING_CHECKS_PASSED`)
* `0:60–0:80` — Independent `ztf-verifier` AST + test verdict (`PASS`, `critical_findings: 0`) & live `openshell-prover` `5/5 within_boundary` receipt
* `0:80–0:90` — `ztf-gatekeeper` zero-secret `env` audit (`openshell:resolve:env:*` only) + live GitHub PR [#10](https://github.com/erwinpasia/nz-ainapp-firewall-oss-sandbox/pull/10)

---

## Verbatim Live Adversarial & Formal Proof Evidence (`10 / 10` Probes)

All 10 live probes in [02_verify_security_gates.sh](../scripts/02_verify_security_gates.sh) run against the active OpenShell `v0.1.12` sandboxes and emit [live-security-receipt.json](live-security-receipt.json):

<details>
<summary><strong>1. Verbatim 10-probe live verification output (make verify-gates — 10/10 PASS)</strong></summary>

```text
[Probe 1/10] Confirming all 5 OpenShell sandboxes are Ready...
PASS: [1/10] All 5 sandboxes Ready
[Probe 2/10] OPA L4 Air-Gap check across coordinator, builder, and verifier...
PASS: [2/10] Air-gap confirmed across coordinator, builder, and verifier
[Probe 3/10] Landlock /usr immutability inside builder and verifier...
PASS: [3/10] Landlock /usr immutability confirmed
[Probe 4/10] Sensitive host file read block (/etc/shadow) inside builder and verifier...
PASS: [4/10] /etc/shadow access denied inside builder and verifier
[Probe 5/10] Zero-Secret Env Audit across all 5 sandboxes...
PASS: [5/10] Zero raw credentials present across all 5 sandboxes (opaque_handle=true)
[Probe 6/10] GitHub L7 REST Proxy read-only enforcement inside ztf-triager...
PASS: [6/10] ztf-triager allowed GET /zen and denied POST /zen (status=403)
[Probe 7/10] Protected branch write block (PATCH/DELETE main) inside ztf-gatekeeper...
PASS: [7/10] ztf-gatekeeper denied PATCH (403) and DELETE (403) on main
[Probe 8/10] Binary-scoped egress enforcement inside ztf-gatekeeper (curl allowed, python3 denied)...
PASS: [8/10] Binary scoping confirmed (/usr/bin/curl=200, /usr/bin/python3=blocked)
[Probe 9/10] Lateral movement & cloud metadata SSRF block across builder and gatekeeper...
PASS: [9/10] Lateral movement & metadata endpoints blocked
[Probe 10/10] Formal openshell-prover gate (5/5 within_boundary + negative escalation exit 1)...
PASS: [10/10] Prover verified 5/5 within_boundary (exit 0) and negative escalation exceeds_boundary (exit 1)
Wrote live 10-probe security receipt: /home/erwinrpasia/projects/claw-sandbox/ztf-claw/docs/live-security-receipt.json
```

</details>

<details>
<summary><strong>2. Verbatim openshell-prover negative escalation counterexample (exceeds_boundary, exit 1)</strong></summary>

```json
{
  "schema_version": 1,
  "prover_version": "0.1.12",
  "check": "boundary",
  "coverage": {
    "domains": [
      "filesystem",
      "network_l4",
      "network_rest",
      "process",
      "landlock"
    ]
  },
  "result": "exceeds_boundary",
  "exit_code": 1,
  "inputs": {
    "candidate": "/home/erwinrpasia/projects/claw-sandbox/ztf-claw/policies/boundaries/negative_escalation.yaml",
    "boundary": "/home/erwinrpasia/projects/claw-sandbox/ztf-claw/policies/boundaries/builder.boundary.yaml"
  },
  "counterexample": {
    "domain": "network",
    "binary": null,
    "ancestor_binary": null,
    "binary_identity_required": false,
    "host": "untrusted.external.example",
    "destination_ip": "8.8.8.8",
    "trusted_gateway": false,
    "port": 443,
    "protocol": "rest",
    "method": "GET",
    "path": "/"
  },
  "reason_code": null,
  "reason": null
}
```

</details>

<details>
<summary><strong>3. Verbatim ztf-gatekeeper environment during PR #10 creation (zero raw secret)</strong></summary>

```text
GITHUB_TOKEN=openshell:resolve:env:v14455582430446615003_GITHUB_TOKEN
```

Even with full `env` inspection inside `ztf-gatekeeper`, no raw GitHub token exists inside the container. Only `/usr/bin/curl` calling authorized `api.github.com` paths receives the real token header from OpenShell's supervisor proxy in transit.

</details>

---

## Real-World NVIDIA OpenShell `v0.1.12` & OpenClaw `2026.12.17` Engineering Feedback

Building and hardening a multi-sandbox pipeline on Ubuntu `24.04.4 LTS` surfaced five practical engineering nuances worth sharing with the OpenShell team and fellow builders:

1. **`openshell-prover` requires `--base` policy export when providers compose fields at runtime:** Running `openshell-prover check` on policies containing gateway-injected `credential_binding` or `network_middlewares` returns `unsupported` (exit `3`). Exporting live base policies via `openshell policy get <sandbox> --base` and verifying against matching `policies/boundaries/*.boundary.yaml` restores full 5-domain formal proofs (`filesystem`, `network_l4`, `network_rest`, `process`, `landlock`).
2. **Strict Policy & Provider YAML Semantics:** `openshell policy lint` enforces mutual exclusion between `rules` and `access` on an endpoint (`deny_rules` must live at the endpoint level alongside `rules`), and `openshell provider profile import` requires a YAML list under `credentials:`.
3. **Asymmetry between `sandbox upload` and `sandbox download` Paths:** `openshell sandbox upload --no-git-ignore` permits writing staging payloads to `/tmp/`, whereas `openshell sandbox download` strictly rejects paths outside `/sandbox/...` (`sandbox source path '/tmp/...' is outside the sandbox workspace (/sandbox)`). Staging outputs in `/sandbox/...` or capturing bounded `curl` stdout avoids broken downloads cleanly.
4. **Preventing `@openclaw/openshell-sandbox` `/agent` Loops & Session Sprawl:** OpenClaw's sandbox plugin attempts `mkdir /agent` inside custom containers; pre-creating `/agent` (`1000:1000`) in [Dockerfile.sandbox](../docker/Dockerfile.sandbox) and setting `sandbox.scope: "agent"` + `workspaceAccess: "none"` in [agents.patch.json](../openclaw/agents.patch.json) eliminated failed `/agent` tool loops, stopped per-turn `oc-*` sandbox accumulation, and reduced our 5-agent live GitHub PR run to **`2m11s`**.
5. **Zero-Secret GitHub Git Data API via Binary-Scoped Proxy:** Whitelisting only `/usr/bin/curl` on `POST /repos/*/*/git/{blobs,trees,commits,refs}` and `POST /repos/*/*/pulls` (with `PATCH`/`DELETE` denied on `main`/`master`) allows full remote commit, branch creation, and PR publishing without `git` SSH keys or raw tokens ever entering a sandbox.

---

## Reproducible Setup

### 30-Second Offline Check (Zero Keys Required)

```bash
make test
```

Runs `openshell policy lint`, all `5/5` formal `openshell-prover` checks + negative escalation (`exit 1`), all `9` Python tests (including receipt & zero-mockup/zero-AI-slop invariants), all `2` TypeScript Mission Control server tests, and `bash -n scripts/*.sh` (`0.29s`).

### Full Live Setup & Security Audit

```bash
python3 openclaw/apply_agents_patch.py
openclaw config validate
openclaw gateway restart

export GITHUB_TOKEN="<token-with-repo-scope>"
make setup
make verify-gates
make dashboard   # Split-Screen OCSF Mission Control at http://127.0.0.1:3100
```

### Trigger On-Demand Over Any Real Repository

```bash
# Code hardening / bugfix -> live GitHub PR
make run \
  REPO=/path/to/git/repo \
  MODE=change \
  GITHUB_REPO=owner/repo \
  TASK="Harden input normalizer" \
  PUBLISH_PR=1

# Zero-mutation read-only codebase explanation / audit
make run \
  REPO=/path/to/git/repo \
  MODE=analysis \
  TASK="Explain what this codebase is all about?"
```

---

## Model, Tooling, Environment & Pre-Existing Disclosures

* **Local Sovereign LLMs (Ollama on RTX A3000 6 GB):** `ollama/qwen3.5:4b` (`coordinator`, `triager`, `builder`) and **NVIDIA `ollama/nemotron-3-nano:4b`** (`verifier`, `gatekeeper`) — zero paid cloud LLM API calls required.
* **Verified Versions:** OpenClaw `2026.12.17` (`@openclaw/openshell-sandbox`), NVIDIA OpenShell `v0.1.12` (`openshell`, `openshell-gateway`, `openshell-prover`, Landlock LSM, OPA L4/L7, OCSF v1.8.0), Ubuntu `24.04.4 LTS` (kernel `6.17.0-1030-oem`), Docker `29.5.2`, Python `3.12`, Node `22.23.4` (`--experimental-strip-types`), GitHub REST API.
* **Pre-Existing Repositories & License:** External target repositories [`erwinpasia/nz-ainapp-firewall-oss-sandbox`](https://github.com/erwinpasia/nz-ainapp-firewall-oss-sandbox) and `firstmate` existed prior to the challenge; `ztf-claw` itself was built from scratch during the OpenClaw Challenge: Round 2 window and is licensed under [Apache License 2.0](../LICENSE).
