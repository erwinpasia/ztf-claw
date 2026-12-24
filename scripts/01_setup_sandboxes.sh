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

SANDBOX_IMAGE="local/ztf-sandbox:24.04"
ROLES=(coordinator triager builder verifier gatekeeper)

echo "[1/5] Enabling global OCSF structured JSON telemetry in OpenShell..."
if ! openshell settings get --global 2>/dev/null | grep -q 'ocsf_json_enabled.*true'; then
  openshell settings set --global --key ocsf_json_enabled --value true
fi

echo "[2/5] Linting all 5 OpenShell policies and running offline openshell-prover checks..."
for role in "${ROLES[@]}"; do
  openshell policy lint "${ZTF_ROOT}/policies/${role}.policy.yaml"
  openshell-prover check \
    "${ZTF_ROOT}/policies/${role}.policy.yaml" \
    --boundary "${ZTF_ROOT}/policies/boundaries/${role}.boundary.yaml" \
    --output json >/dev/null
done

echo "[3/5] Building clean developer sandbox image (${SANDBOX_IMAGE})..."
docker build -f "${ZTF_ROOT}/docker/Dockerfile.sandbox" -t "${SANDBOX_IMAGE}" "${ZTF_ROOT}/docker"

echo "[4/5] Configuring optional real GitHub provider (ztf-github)..."
openshell sandbox delete ztf-gatekeeper >/dev/null 2>&1 || true
openshell provider delete ztf-github >/dev/null 2>&1 || true
openshell provider profile delete ztf-github >/dev/null 2>&1 || true

GATEKEEPER_PROVIDER_FLAG=()
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  openshell provider profile lint -f "${ZTF_ROOT}/policies/ztf-github.profile.yaml"
  openshell provider profile import -f "${ZTF_ROOT}/policies/ztf-github.profile.yaml"
  openshell provider create \
    --name ztf-github \
    --type ztf-github \
    --credential GITHUB_TOKEN
  GATEKEEPER_PROVIDER_FLAG=(--provider ztf-github)
  echo "Registered ztf-github provider from host GITHUB_TOKEN env (opaque handle only inside sandbox)."
else
  echo "GITHUB_TOKEN not set in host env; ztf-gatekeeper will start without GitHub write provider (--publish-pr disabled)."
fi

echo "[5/5] Provisioning 5 isolated OpenShell sandboxes..."
for role in "${ROLES[@]}"; do
  sb="ztf-${role}"
  openshell sandbox delete "${sb}" >/dev/null 2>&1 || true
  if [[ "${role}" == "gatekeeper" && ${#GATEKEEPER_PROVIDER_FLAG[@]} -gt 0 ]]; then
    openshell sandbox create \
      --name "${sb}" \
      --from "${SANDBOX_IMAGE}" \
      --policy "${ZTF_ROOT}/policies/${role}.policy.yaml" \
      "${GATEKEEPER_PROVIDER_FLAG[@]}" \
      --detach \
      --no-tty
  else
    openshell sandbox create \
      --name "${sb}" \
      --from "${SANDBOX_IMAGE}" \
      --policy "${ZTF_ROOT}/policies/${role}.policy.yaml" \
      --detach \
      --no-tty
  fi
done

openshell sandbox list
