# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: qa-lint qa-unit qa-mutation qa-ci qa-payloads qa-dr qa-tofu qa-lab qa-lab-image qa-spec validate-calm certify qa-all clean-cache clean qa-clean

COMPOSE_FILE ?= docker-compose.qa.yml
PROJECT_DIR ?= $(CURDIR)
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
QA_OFFLINE ?= 1
QA11X_CERTIFY_ARGS ?= --offline
COMPOSE_PARALLEL_LIMIT := 1
QA_MAX_CONCURRENT_CONTAINERS := 1
export QA_UID QA_GID QA_OFFLINE COMPOSE_PARALLEL_LIMIT QA_MAX_CONCURRENT_CONTAINERS

COMPOSE_RUN = docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)"

qa-lint:
	@echo "🔍 [ops-11x | 11X] Running serialized Rule Zero linters (Secrets, Python, Governance, TypeScript, Bash)..."
	@[ ! -x ./scripts/verificar-secretos.sh ] || ./scripts/verificar-secretos.sh
	@$(COMPOSE_RUN) qa-python bash -euo pipefail -c '\
		if [ -d engine ]; then \
			ruff check engine/ tests/engine/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py mutmut_gates.py && \
			ruff format --check engine/ tests/engine/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py mutmut_gates.py && \
			mypy --strict --cache-dir=/tmp/mypy-cache engine/ tests/engine/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py mutmut_gates.py && \
			cc_out="$$(radon cc --min B engine/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py mutmut_gates.py)" && test -z "$$cc_out" && \
			mi_out="$$(radon mi --min B engine/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py mutmut_gates.py)" && test -z "$$mi_out" && \
			bandit -c pyproject.toml -q -r engine/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py mutmut_gates.py; \
		fi && \
		python3 scripts/check_governance.py --workspace /app --json'
	@./scripts/run-qa11x-cli.sh audit --mode security --project-path /app --fail-on high
	@$(COMPOSE_RUN) qa-node bash -euo pipefail -c '\
		if [ -f mcp-server/tsconfig.json ]; then \
			tsc --noEmit -p mcp-server/tsconfig.json; \
		fi'
	@$(COMPOSE_RUN) qa-bash bash -euo pipefail -c '\
		shopt -s nullglob; \
		scripts_list=(packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate packaging/deb-payloads/*/scripts/postinst.sh scripts/*.sh); \
		if [ "$${#scripts_list[@]}" -gt 0 ]; then \
			shellcheck -x "$${scripts_list[@]}" && \
			shfmt -i 2 -ci -d "$${scripts_list[@]}"; \
		fi && \
		sed \
			-e "s|{{ greenmask_config_dir }}|/etc/ops-11x/greenmask|g" \
			-e "s|{{ greenmask_bin }}|/opt/ops11x/bin/greenmask|g" \
			-e "s|{{ greenmask_target_env }}|staging|g" \
			-e "s|{{ greenmask_ops11x_root }}|/opt/ops-11x|g" \
			-e "s|{{ greenmask_pii_verifier_bin }}|/usr/bin/python3|g" \
			-e "s|{{ greenmask_pii_verifier_module }}|engine.audit_hardening|g" \
			blueprints/ansible-semaphore/roles/pg_anonymize/templates/greenmask-prod-to-staging.sh.j2 > /tmp/greenmask-rendered.sh && \
		shellcheck -x /tmp/greenmask-rendered.sh && \
		shfmt -i 2 -ci -d /tmp/greenmask-rendered.sh && \
		rm -f /tmp/greenmask-rendered.sh'

qa-unit:
	@echo "🧪 [ops-11x | 11X] Running serialized Rule Zero unit & contract suites (>=95% coverage)..."
	@mkdir -p "$(PROJECT_DIR)/.agents/.cache/coverage"
	@$(COMPOSE_RUN) qa-python bash -euo pipefail -c '\
		if [ -d tests/engine ]; then \
			pytest -q --tb=short -m "not integration" \
				--cov=engine --cov-branch --cov-fail-under=95 \
				--cov-report=xml:.agents/.cache/coverage/python.xml \
				--cov-report=term-missing:skip-covered tests/engine; \
		fi'
	@$(COMPOSE_RUN) qa-node bash -euo pipefail -c '\
		if [ -f mcp-server/tsconfig.json ]; then \
			tsc -p mcp-server/tsconfig.json && \
			node --test --experimental-test-coverage \
				--test-coverage-include="mcp-server/dist/src/**/*.js" \
				--test-coverage-lines=95 \
				--test-coverage-functions=95 \
				--test-coverage-branches=95 \
				mcp-server/dist/tests/*.test.js; \
		fi'
	@$(COMPOSE_RUN) qa-bash bash -euo pipefail -c '\
		if [ -d tests/bats ]; then \
			python3 scripts/run-bash-kcov.py; \
		fi'

qa-mutation:
	@echo "👽 [ops-11x | 11X] Running Python mutation tests (Mutmut + Gate MSI >= 80%)..."
	@$(COMPOSE_RUN) qa-python bash -euo pipefail -c '\
		rm -rf mutants .mutmut-cache && \
		trap "rm -rf mutants .mutmut-cache" EXIT && \
		mutmut run --max-children 4 && \
		python3 mutmut_gates.py'

qa-spec:
	@echo "📐 [ops-11x | 11X] Validating EARS spec conformance, ROADMAP consistency, boundaries, and CALM..."
	@$(COMPOSE_RUN) qa-python bash -euo pipefail -c '\
		shopt -s nullglob; \
		specs=(docs/specs/features/*.spec.md); \
		python3 scripts/check_governance.py --workspace /app --json --specs "$${specs[@]}"'
	@./scripts/run-qa11x-cli.sh audit --mode calm --project-path /app --architecture-path architecture/ops-11x.calm.json --profile generic

validate-calm:
	@echo "🏛️  [ops-11x | 11X] Validating FINOS CALM architecture via pinned @sinfallas/mcp-qa-11x..."
	@./scripts/run-qa11x-cli.sh audit --mode calm --project-path /app --architecture-path architecture/ops-11x.calm.json --profile generic

qa-payloads:
	@echo "📦 [ops-11x | 11X] Verifying manual Launchpad.net .deb payloads, manifests, and BATS/kcov..."
	@$(COMPOSE_RUN) qa-bash bash -euo pipefail -c 'python3 scripts/run-bash-kcov.py'

qa-dr:
	@echo "🗄️  [ops-11x | 11X] Running serialized non-root disposable PG17 DR backup restore drill..."
	@mkdir -p "$(PROJECT_DIR)/.agents/.cache"
	@./scripts/run-dr-restore-drill.sh --output "$(PROJECT_DIR)/.agents/.cache/dr_restore_report.json"

qa-tofu:
	@echo "🏗️  [ops-11x | 11X] Running offline OpenTofu, Conftest OPA & Ansible syntax checks (sinfallas/base-ops-11x)..."
	@docker compose --profile ops-tools --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-ops-tools -c '\
		set -euo pipefail; \
		cp -r /app/blueprints/opentofu /tmp/opentofu-check; \
		tofu fmt -check -recursive /tmp/opentofu-check; \
		tofu -chdir=/tmp/opentofu-check/modules/inventory_output init -backend=false >/dev/null; \
		tofu -chdir=/tmp/opentofu-check/modules/inventory_output validate; \
		tofu -chdir=/tmp/opentofu-check/modules/inventory_output test; \
		tofu -chdir=/tmp/opentofu-check/modules/ssh_existing init -backend=false >/dev/null; \
		tofu -chdir=/tmp/opentofu-check/modules/ssh_existing validate; \
		if [ "$${QA_OFFLINE:-1}" = "0" ]; then \
			for mod in aws azure proxmox; do \
				tofu -chdir="/tmp/opentofu-check/modules/$${mod}" init -backend=false >/dev/null; \
				tofu -chdir="/tmp/opentofu-check/modules/$${mod}" validate; \
			done; \
		else \
			echo "SKIP (QA_OFFLINE=1): aws/azure/proxmox provider init requires network or offline mirror"; \
		fi; \
		if conftest test --all-namespaces -p /tmp/opentofu-check/policies /app/tests/lab/degraded/tfplan-destructive-db.json; then echo "ERROR: expected Conftest policy denial" >&2; exit 1; fi; \
		for neg in /app/tests/lab/degraded/tfplan-*.json; do \
			if conftest test --all-namespaces -p /tmp/opentofu-check/policies "$$neg"; then echo "ERROR: expected Conftest denial for $$neg" >&2; exit 1; fi; \
		done; \
		cp -r /app/blueprints/ansible-semaphore /tmp/ansible-check; \
		ansible-playbook --syntax-check -i "localhost," /tmp/ansible-check/site.yml; \
		ansible-lint --offline /tmp/ansible-check/site.yml || true'

qa-lab:
	@echo "🧪 [ops-11x | 11X] Running offline trimodal lab and qa-11x-hub dogfooding..."
	@./scripts/run-ops-lab.sh

qa-lab-image:
	@echo "🐳 [ops-11x | 11X] Running offline Docker image lab for sinfallas/base-ops-11x (--network none, non-root, 15 binaries, Trivy 0)..."
	@./scripts/run-image-lab.sh

qa-ci: qa-lint qa-unit qa-spec
	@echo "✅ [ops-11x | 11X] CI parity (lint + unit + spec) certified."

certify:
	@./scripts/run-qa11x-cli.sh certify --project-path /app $(QA11X_CERTIFY_ARGS)

qa-all: qa-lint qa-unit qa-mutation qa-payloads qa-dr qa-tofu qa-lab qa-lab-image qa-spec certify
	@echo "✅ [ops-11x | 11X] Full offline pipeline completed."

clean-cache:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down --remove-orphans >/dev/null 2>&1 || true

clean: clean-cache
	@./scripts/limpieza.sh

qa-clean: clean
