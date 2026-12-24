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

.PHONY: setup lint prover test verify-gates dashboard run clean

ZTF_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
ROLES := coordinator triager builder verifier gatekeeper

lint:
	@for role in $(ROLES); do \
		openshell policy lint "$(ZTF_ROOT)/policies/$${role}.policy.yaml" || exit 1; \
	done

prover: lint
	@for role in $(ROLES); do \
		openshell-prover check "$(ZTF_ROOT)/policies/$${role}.policy.yaml" \
			--boundary "$(ZTF_ROOT)/policies/boundaries/$${role}.boundary.yaml" \
			--output json || exit 1; \
	done
	@bash -c 'set +e; openshell-prover check "$(ZTF_ROOT)/policies/boundaries/negative_escalation.yaml" --boundary "$(ZTF_ROOT)/policies/boundaries/builder.boundary.yaml" --output json; rc=$$?; [ "$$rc" -eq 1 ]'

test: prover
	python3 -m unittest discover -s "$(ZTF_ROOT)/tests" -v
	node --experimental-strip-types "$(ZTF_ROOT)/dashboard/server/ocsf_collector.test.ts"
	bash -n "$(ZTF_ROOT)"/scripts/*.sh

setup:
	"$(ZTF_ROOT)/scripts/01_setup_sandboxes.sh"

verify-gates:
	"$(ZTF_ROOT)/scripts/02_verify_security_gates.sh"

dashboard:
	PORT=$${PORT:-3100} ZTF_ROOT="$(ZTF_ROOT)" node --experimental-strip-types "$(ZTF_ROOT)/dashboard/server/index.ts"

run:
	@test -n "$(REPO)" || (echo "Usage: make run REPO=/path/to/git/repo TASK='...' [MODE=auto|change|analysis] [GITHUB_REPO=owner/repo ISSUE=12] [TEST_CMD='...'] [PUBLISH_PR=1]" && exit 2)
	"$(ZTF_ROOT)/scripts/03_run_ondemand.sh" \
		--repo "$(REPO)" \
		$(if $(TASK),--task "$(TASK)",) \
		$(if $(MODE),--mode "$(MODE)",) \
		$(if $(GITHUB_REPO),--github-repo "$(GITHUB_REPO)",) \
		$(if $(ISSUE),--issue "$(ISSUE)",) \
		$(if $(TEST_CMD),--test-cmd "$(TEST_CMD)",) \
		$(if $(PUBLISH_PR),--publish-pr,)

clean:
	@for role in $(ROLES); do \
		openshell sandbox delete "ztf-$${role}" >/dev/null 2>&1 || true; \
	done
