# ZTF-Claw Standing Engineering Rules (Pure-GSEG)

1. **Zero Mockups or Synthetic Fixtures:** All operations run against real Git repositories, real test suites, and GitHub (`api.github.com:443`). Do not create fake Git forge servers, decoy secrets, or hardcoded code patches.
2. **Zero Simulated Security Blocks:** Every allow/deny signal surfaced in the dashboard, CLI, and demo originates from Linux Landlock LSM (`hard_requirement`), OpenShell OPA L4 (`NET:OPEN`), OpenShell L7 HTTP Proxy (`HTTP:*`), or `openshell-prover` exit codes.
3. **5-Agent Separation (`coordinator`, `triager`, `builder`, `verifier`, `gatekeeper`):** Every OpenClaw agent owns a unique `workspace` and `agentDir` with OpenShell sandboxing (`sandbox.mode: "all"`, `backend: "openshell"`).
4. **Zero Secret Exposure:** Never store raw tokens in Docker layers, Git history, or sandbox environments. GitHub write credentials are managed exclusively by OpenShell's `ztf-github` credential provider.
5. **Reproducible Gates:** Every change must pass `make lint`, `make prover`, `make test`, and `make verify-gates`.
