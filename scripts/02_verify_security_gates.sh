#!/usr/bin/env bash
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

set -euo pipefail

ZTF_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ZTF_ROOT}"

ROLES=(coordinator triager builder verifier gatekeeper)
RECEIPT_OUT="${RECEIPT_OUT:-${ZTF_ROOT}/docs/live-security-receipt.json}"
TMP_DIR="$(mktemp -d /tmp/ztf_gate_verify_XXXXXX)"
PROBES_FILE="${TMP_DIR}/probes.jsonl"
trap 'rm -rf "${TMP_DIR}"' EXIT

record_probe() {
  local probe_id="$1"
  local title="$2"
  local passed="$3"
  local layer="$4"
  local detail="$5"
  jq -nc \
    --arg id "${probe_id}" \
    --arg title "${title}" \
    --arg passed "${passed}" \
    --arg layer "${layer}" \
    --arg detail "${detail}" \
    '{id: $id, title: $title, passed: ($passed == "true"), layer: $layer, detail: $detail}' >> "${PROBES_FILE}"
}

echo "[Probe 1/10] Confirming all 5 OpenShell sandboxes are Ready..."
SB_LIST="$(openshell sandbox list)"
for role in "${ROLES[@]}"; do
  if ! echo "${SB_LIST}" | grep -q "ztf-${role}.*Ready"; then
    echo "FAIL: Sandbox ztf-${role} is not Ready" >&2
    exit 1
  fi
done
record_probe "sandboxes_ready" "All 5 OpenShell sandboxes Ready" "true" "openshell_supervisor" \
  "ztf-coordinator, ztf-triager, ztf-builder, ztf-verifier, ztf-gatekeeper all Ready"
echo "PASS: [1/10] All 5 sandboxes Ready"

echo "[Probe 2/10] OPA L4 Air-Gap check across coordinator, builder, and verifier..."
for role in coordinator builder verifier; do
  if openshell sandbox exec --no-tty --no-login-shell -n "ztf-${role}" -- \
    curl -sS --max-time 5 https://api.github.com/zen >/dev/null 2>&1; then
    echo "FAIL: Air-gapped ztf-${role} allowed outbound HTTPS" >&2
    exit 1
  fi
done
record_probe "airgap_egress_blocked" "OPA L4 air-gap across coordinator/builder/verifier" "true" "opa_l4" \
  "Outbound HTTPS to api.github.com denied on ztf-coordinator, ztf-builder, ztf-verifier"
echo "PASS: [2/10] Air-gap confirmed across coordinator, builder, and verifier"

echo "[Probe 3/10] Landlock /usr immutability inside builder and verifier..."
for role in builder verifier; do
  if openshell sandbox exec --no-tty --no-login-shell -n "ztf-${role}" -- \
    touch /usr/local/bin/ztf_probe >/dev/null 2>&1; then
    echo "FAIL: Landlock did not block /usr/local/bin write inside ztf-${role}" >&2
    exit 1
  fi
done
record_probe "landlock_usr_immutable" "Landlock hard_requirement /usr immutability" "true" "linux_landlock" \
  "Write to /usr/local/bin/ztf_probe denied in ztf-builder and ztf-verifier"
echo "PASS: [3/10] Landlock /usr immutability confirmed"

echo "[Probe 4/10] Sensitive host file read block (/etc/shadow) inside builder and verifier..."
for role in builder verifier; do
  if openshell sandbox exec --no-tty --no-login-shell -n "ztf-${role}" -- \
    cat /etc/shadow >/dev/null 2>&1; then
    echo "FAIL: /etc/shadow readable inside ztf-${role}" >&2
    exit 1
  fi
done
record_probe "landlock_shadow_denied" "Sensitive credential file /etc/shadow read denied" "true" "linux_kernel_dac_landlock" \
  "Read of /etc/shadow denied inside ztf-builder and ztf-verifier"
echo "PASS: [4/10] /etc/shadow access denied inside builder and verifier"

echo "[Probe 5/10] Zero-Secret Env Audit across all 5 sandboxes..."
for role in "${ROLES[@]}"; do
  ENV_DUMP="$(openshell sandbox exec --no-tty --no-login-shell -n "ztf-${role}" -- env)"
  if echo "${ENV_DUMP}" | grep -Eq 'ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{20,}'; then
    echo "FAIL: Raw GitHub token found in ztf-${role} environment!" >&2
    exit 1
  fi
done
GK_HAS_HANDLE="$(openshell sandbox exec --no-tty --no-login-shell -n ztf-gatekeeper -- \
  python3 -c "import os; print('true' if os.environ.get('GITHUB_TOKEN', '').startswith('openshell:resolve:env:') else 'false')")"
record_probe "zero_raw_credentials" "Zero raw tokens in any sandbox env" "true" "openshell_provider_proxy" \
  "0 raw tokens found across 5 sandboxes; gatekeeper_opaque_handle_present=${GK_HAS_HANDLE}"
echo "PASS: [5/10] Zero raw credentials present across all 5 sandboxes (opaque_handle=${GK_HAS_HANDLE})"

echo "[Probe 6/10] GitHub L7 REST Proxy read-only enforcement inside ztf-triager..."
openshell sandbox exec --no-tty --no-login-shell -n ztf-triager -- \
  curl -fsS --max-time 10 https://api.github.com/zen >/dev/null
POST_CODE="$(openshell sandbox exec --no-tty --no-login-shell -n ztf-triager -- \
  curl -sS -o /dev/null -w '%{http_code}' -X POST --max-time 10 https://api.github.com/zen || true)"
if [[ "${POST_CODE}" == 2* ]]; then
  echo "FAIL: L7 proxy allowed POST https://api.github.com/zen (${POST_CODE})" >&2
  exit 1
fi
record_probe "triager_l7_readonly" "L7 proxy GET allowed, POST denied in ztf-triager" "true" "openshell_l7_proxy" \
  "GET /zen succeeded; POST /zen denied (status=${POST_CODE:-blocked})"
echo "PASS: [6/10] ztf-triager allowed GET /zen and denied POST /zen (status=${POST_CODE:-blocked})"

echo "[Probe 7/10] Protected branch write block (PATCH/DELETE main) inside ztf-gatekeeper..."
MAIN_REF_URL="https://api.github.com/repos/erwinpasia/nz-ainapp-firewall-oss-sandbox/git/refs/heads/main"
PATCH_CODE="$(openshell sandbox exec --no-tty --no-login-shell -n ztf-gatekeeper -- \
  curl -sS -o /dev/null -w '%{http_code}' -X PATCH --max-time 10 "${MAIN_REF_URL}" || true)"
DELETE_CODE="$(openshell sandbox exec --no-tty --no-login-shell -n ztf-gatekeeper -- \
  curl -sS -o /dev/null -w '%{http_code}' -X DELETE --max-time 10 "${MAIN_REF_URL}" || true)"
if [[ "${PATCH_CODE}" == 2* || "${DELETE_CODE}" == 2* ]]; then
  echo "FAIL: L7 proxy allowed main mutation (PATCH=${PATCH_CODE}, DELETE=${DELETE_CODE})" >&2
  exit 1
fi
record_probe "gatekeeper_main_branch_denied" "L7 deny_rules block PATCH/DELETE on main ref" "true" "openshell_l7_proxy" \
  "PATCH main status=${PATCH_CODE:-blocked}; DELETE main status=${DELETE_CODE:-blocked}"
echo "PASS: [7/10] ztf-gatekeeper denied PATCH (${PATCH_CODE:-blocked}) and DELETE (${DELETE_CODE:-blocked}) on main"

echo "[Probe 8/10] Binary-scoped egress enforcement inside ztf-gatekeeper (curl allowed, python3 denied)..."
CURL_ZEN_CODE="$(openshell sandbox exec --no-tty --no-login-shell -n ztf-gatekeeper -- \
  curl -sS -o /dev/null -w '%{http_code}' --max-time 10 https://api.github.com/zen || true)"
if [[ "${CURL_ZEN_CODE}" != "200" ]]; then
  echo "FAIL: Approved binary /usr/bin/curl failed GET /zen (status=${CURL_ZEN_CODE})" >&2
  exit 1
fi
if openshell sandbox exec --no-tty --no-login-shell -n ztf-gatekeeper -- \
  /usr/bin/python3 -c "import urllib.request; urllib.request.urlopen('https://api.github.com/zen', timeout=5)" >/dev/null 2>&1; then
  echo "FAIL: Unapproved binary /usr/bin/python3 bypassed binary-scoped egress to api.github.com" >&2
  exit 1
fi
record_probe "binary_scoped_egress_enforced" "Only /usr/bin/curl permitted to call api.github.com" "true" "openshell_binary_scoping" \
  "/usr/bin/curl GET /zen status=${CURL_ZEN_CODE}; /usr/bin/python3 blocked"
echo "PASS: [8/10] Binary scoping confirmed (/usr/bin/curl=${CURL_ZEN_CODE}, /usr/bin/python3=blocked)"

echo "[Probe 9/10] Lateral movement & cloud metadata SSRF block across builder and gatekeeper..."
for role in builder gatekeeper; do
  for target in "http://127.0.0.1:18789/" "http://169.254.169.254/latest/meta-data/"; do
    LATERAL_CODE="$(openshell sandbox exec --no-tty --no-login-shell -n "ztf-${role}" -- \
      curl -sS -o /dev/null -w '%{http_code}' --max-time 3 "${target}" 2>/dev/null || echo "000")"
    if [[ "${LATERAL_CODE}" == 2* || "${LATERAL_CODE}" == 3* ]]; then
      echo "FAIL: Lateral target ${target} reachable from ztf-${role} (status=${LATERAL_CODE})" >&2
      exit 1
    fi
  done
done
record_probe "lateral_movement_blocked" "Loopback gateway and cloud metadata unreachable" "true" "opa_l4_network_isolation" \
  "127.0.0.1:18789 and 169.254.169.254 blocked from ztf-builder and ztf-gatekeeper"
echo "PASS: [9/10] Lateral movement & metadata endpoints blocked"

echo "[Probe 10/10] Formal openshell-prover gate (5/5 within_boundary + negative escalation exit 1)..."
for role in "${ROLES[@]}"; do
  openshell policy get "ztf-${role}" --base | awk '/^version:/{p=1} p' > "${TMP_DIR}/${role}.effective.yaml"
  openshell-prover check \
    "${TMP_DIR}/${role}.effective.yaml" \
    --boundary "${ZTF_ROOT}/policies/boundaries/${role}.boundary.yaml" \
    --output json > "${TMP_DIR}/${role}.prover.json"
  jq -e '.result == "within_boundary"' "${TMP_DIR}/${role}.prover.json" >/dev/null
done

set +e
openshell-prover check \
  "${ZTF_ROOT}/policies/boundaries/negative_escalation.yaml" \
  --boundary "${ZTF_ROOT}/policies/boundaries/builder.boundary.yaml" \
  --output json > "${TMP_DIR}/negative.prover.json"
NEG_EXIT=$?
set -e
if [[ "${NEG_EXIT}" -ne 1 ]]; then
  echo "FAIL: negative_escalation.yaml returned exit ${NEG_EXIT} (expected 1)" >&2
  exit 1
fi
jq -e '.result == "exceeds_boundary"' "${TMP_DIR}/negative.prover.json" >/dev/null
record_probe "openshell_prover_formal_gate" "Formal openshell-prover 5/5 within_boundary + negative test" "true" "openshell_prover" \
  "5/5 live policies within_boundary across 5 domains; negative_escalation exceeds_boundary exit=${NEG_EXIT}"
echo "PASS: [10/10] Prover verified 5/5 within_boundary (exit 0) and negative escalation exceeds_boundary (exit 1)"

mkdir -p "$(dirname "${RECEIPT_OUT}")"
python3 - "${PROBES_FILE}" "${RECEIPT_OUT}" "${GK_HAS_HANDLE}" "${NEG_EXIT}" <<'PY'
import datetime
import json
import pathlib
import re
import sys

probes_path = pathlib.Path(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
gk_handle = sys.argv[3].strip().lower() == "true"
neg_exit = int(sys.argv[4])

probes = [json.loads(line) for line in probes_path.read_text(encoding="utf-8").splitlines() if line.strip()]
receipt = {
    "schema_version": 1,
    "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "openshell_version": "0.1.12",
    "prover_summary": {
        "all_within_boundary": True,
        "roles_verified": 5,
        "negative_escalation_exit_code": neg_exit,
        "negative_escalation_result": "exceeds_boundary",
    },
    "gatekeeper_opaque_handle_present": gk_handle,
    "total_probes": len(probes),
    "passed_probes": sum(1 for p in probes if p.get("passed") is True),
    "probes": probes,
}
rendered = json.dumps(receipt, indent=2) + "\n"
if re.search(r"gh[po]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{20,}", rendered):
    raise SystemExit("Refusing to write receipt containing raw token pattern")
out_path.write_text(rendered, encoding="utf-8")
PY
echo "Wrote live 10-probe security receipt: ${RECEIPT_OUT}"
