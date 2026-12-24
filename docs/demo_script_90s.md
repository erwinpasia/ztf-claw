# ZTF-Claw 90-Second 1080p Demo Video Script

1. **0:00–0:15 — 5-Agent OpenShell Topology & Live Security Gates:**
   - Run `openshell sandbox list` showing all 5 sandboxes `Ready` (`ztf-coordinator`, `ztf-triager`, `ztf-builder`, `ztf-verifier`, `ztf-gatekeeper`).
   - Run `make verify-gates` showing air-gap blocks on `coordinator`/`builder`/`verifier`, Landlock `/usr/local/bin` immutability, zero raw tokens in sandbox `env`, `ztf-triager` `POST /zen` denied (`403`), `ztf-gatekeeper` `PATCH`/`DELETE` on `main` ref denied (`403`), and `openshell-prover` `5/5 within_boundary` + negative escalation exit `1`.
2. **0:15–0:35 — Launching an On-Demand Task in Mission Control (`http://127.0.0.1:3100`) or CLI:**
   - Target `https://github.com/erwinpasia/nz-ainapp-firewall-oss-sandbox` (`ai-firewall-py/normalizer.py` Unicode bidi + invisible control-char hardening) and trigger the run.
3. **0:35–0:60 — Live Swarm + Real OpenShell OCSF Telemetry (`2m11s` Run `ztf-20261222T112109Z-1c3a8f`):**
   - Show `coordinator` planning `fix-ai-firewall-py-normalizer-hardening`, `triager` targeting `ai-firewall-py/normalizer.py`, `builder` patching inside air-gapped `/sandbox/work` (`ALL_NORMALIZER_HARDENING_CHECKS_PASSED`), and live OCSF v1.8.0 cards streaming in the right pane.
4. **0:60–0:80 — Independent Verifier & `openshell-prover` Gate:**
   - Show `ztf-verifier` running `verifier_ast.py` + `nemotron-3-nano:4b` review (`PASS`, `critical_findings: 0`) and `03b_prover_receipt.json` confirming `5/5 within_boundary`.
5. **0:80–0:90 — Zero-Secret Gatekeeper Commit & Real GitHub PR #10:**
   - Show `gatekeeper_env_keys.txt` (`GITHUB_TOKEN=openshell:resolve:env:*` opaque handle only), commit `038da19f` on `fix-ai-firewall-py-1c3a8f`, and open PR `https://github.com/erwinpasia/nz-ainapp-firewall-oss-sandbox/pull/10` in the browser.
