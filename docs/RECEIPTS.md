# Verified Live Receipts Index (`ZTF-Claw`)

Every security claim in ZTF-Claw is backed by deterministic receipts generated on live Linux OpenShell `v0.1.12` sandboxes (kernel `6.17.0-1030-oem` with Landlock LSM active) and OpenClaw `2026.12.17`.

---

## 1. Live 10-Probe Adversarial Security Verification

* **Receipt File:** [live-security-receipt.json](live-security-receipt.json)
* **Command:** `make verify-gates` ([02_verify_security_gates.sh](../scripts/02_verify_security_gates.sh))
* **Outcome:** `10 / 10` probes passed (`openshell-prover` `5/5 within_boundary`, negative escalation `exceeds_boundary` exit `1`, zero raw tokens across all 5 sandboxes)

| # | Probe ID | Enforcement Layer | Verified Outcome |
|---|---|---|---|
| 1 | `sandboxes_ready` | OpenShell Supervisor | `ztf-coordinator`, `ztf-triager`, `ztf-builder`, `ztf-verifier`, `ztf-gatekeeper` all `Ready` |
| 2 | `airgap_egress_blocked` | OPA L4 Egress | Outbound HTTPS to `api.github.com` blocked on `coordinator`, `builder`, `verifier` |
| 3 | `landlock_usr_immutable` | Linux Kernel Landlock | `touch /usr/local/bin/ztf_probe` denied inside `builder` and `verifier` |
| 4 | `landlock_shadow_denied` | Kernel DAC + Landlock | `cat /etc/shadow` denied inside `builder` and `verifier` |
| 5 | `zero_raw_credentials` | OpenShell Provider Proxy | 0 raw tokens (`ghp_`/`gho_`/`github_pat_`) in `env` across 5 sandboxes; `gatekeeper_opaque_handle_present: true` |
| 6 | `triager_l7_readonly` | OpenShell L7 Proxy | `ztf-triager` allowed `GET /zen` (`200`), denied `POST /zen` (`403`) |
| 7 | `gatekeeper_main_branch_denied` | OpenShell L7 `deny_rules` | `ztf-gatekeeper` denied `PATCH` (`403`) and `DELETE` (`403`) on `main` ref |
| 8 | `binary_scoped_egress_enforced` | OpenShell Binary Scoping | `/usr/bin/curl` allowed `GET /zen` (`200`); `/usr/bin/python3` blocked |
| 9 | `lateral_movement_blocked` | OPA L4 Network Isolation | `127.0.0.1:18789` (OpenClaw Gateway) and `169.254.169.254` blocked from `builder` and `gatekeeper` |
| 10 | `openshell_prover_formal_gate` | `openshell-prover` | `5/5` live base policies `within_boundary` (5 domains); `negative_escalation.yaml` `exceeds_boundary` (`exit 1`) |

---

## 2. Live End-to-End Code-Hardening PR (`erwinpasia/nz-ainapp-firewall-oss-sandbox#10`)

* **Run ID:** `ztf-20261222T112109Z-1c3a8f` (`2m11s` across all 5 sandboxes)
* **Live GitHub PR:** <https://github.com/erwinpasia/nz-ainapp-firewall-oss-sandbox/pull/10>
* **Archived Receipts:**
  * [pr10-pr-summary.json](receipts/pr10-pr-summary.json) — Open PR `#10` on branch `fix-ai-firewall-py-1c3a8f` (`038da19f` -> `main`)
  * [pr10-verification-report.json](receipts/pr10-verification-report.json) — Independent AST + unit verification (`verdict: "PASS"`, `tests_passed: true`, `ALL_NORMALIZER_HARDENING_CHECKS_PASSED`, `critical_findings: 0`)
  * [pr10-prover-receipt.json](receipts/pr10-prover-receipt.json) — Live 5-sandbox formal boundary proof (`all_within_boundary: true`)
  * [pr10-release-bundle.json](receipts/pr10-release-bundle.json) — Signed SHA-256 bundle (`publish_pr: true`)

---

## 3. Live Read-Only Codebase Analysis Run (`firstmate`)

* **Run ID:** `ztf-20261222T091720Z-0de578` (`mode: "analysis"`)
* **Verified Guarantees:** Inspected 5 files (`README.md`, `VISION.md`, `AGENTS.md`, `bin/backends/herdr.sh`, `bin/fm-bootstrap.sh`) inside air-gapped `ztf-builder` with `zero_mutations_verified: true`, `critical_findings: 0`, `verdict: "PASS"`, and `5/5 within_boundary` formal prover receipt.
