# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: qa-lint qa-unit qa-mutation qa-ci qa-deb qa-lab qa-spec certify qa-all clean-cache clean qa-clean

COMPOSE_FILE ?= docker-compose.qa.yml
PROJECT_DIR ?= $(CURDIR)
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
QA_OFFLINE ?= 1
COMPOSE_PARALLEL_LIMIT := 1
QA_MAX_CONCURRENT_CONTAINERS := 1
export QA_UID QA_GID QA_OFFLINE COMPOSE_PARALLEL_LIMIT QA_MAX_CONCURRENT_CONTAINERS

COMPOSE_RUN = docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)"

qa-lint:
	@echo "🔍 [ops-11x | 11X] Running serialized Rule Zero linters (Secrets, Python, TypeScript, Bash)..."
	@[ ! -x ./scripts/verificar-secretos.sh ] || ./scripts/verificar-secretos.sh
	@$(COMPOSE_RUN) qa-python bash -euo pipefail -c '\
		if [ -d engine ]; then \
			ruff check engine/ tests/engine/ && \
			ruff format --check engine/ tests/engine/ && \
			mypy --strict --cache-dir=/tmp/mypy-cache engine/ && \
			cc_out="$$(radon cc --min B engine/)" && test -z "$$cc_out" && \
			mi_out="$$(radon mi --min B engine/)" && test -z "$$mi_out" && \
			bandit -c pyproject.toml -q -r engine/; \
		fi && \
		python3 .agents/scripts/verify_json_no_duplicate_keys.py && \
		python3 .agents/scripts/lint_workflows.py --workspace /app'
	@$(COMPOSE_RUN) qa-node bash -euo pipefail -c '\
		if [ -f mcp-server/tsconfig.json ]; then \
			tsc --noEmit -p mcp-server/tsconfig.json; \
		fi'
	@$(COMPOSE_RUN) qa-bash bash -euo pipefail -c '\
		shopt -s nullglob; \
		scripts_list=(packaging/deb/build-deb-offline.sh packaging/deb/ops-11x-deploy-gate/usr/local/lib/ops-11x/deploy-gate packaging/deb/*/DEBIAN/postinst packaging/deb/*/DEBIAN/prerm scripts/run-ops-lab.sh); \
		if [ "$${#scripts_list[@]}" -gt 0 ]; then \
			shellcheck -x "$${scripts_list[@]}" && \
			shfmt -i 2 -ci -d "$${scripts_list[@]}"; \
		fi'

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
	@echo "📐 [ops-11x | 11X] Validating EARS spec conformance, ROADMAP consistency, and boundaries..."
	@$(COMPOSE_RUN) qa-python bash -euo pipefail -c '\
		python3 .agents/scripts/verify_roadmap_consistency.py && \
		python3 .agents/scripts/verify_spec_conformance.py --spec docs/specs/features/v010-secure-deploy-and-bootstrap.spec.md'

qa-deb:
	@echo "📦 [ops-11x | 11X] Building reproducible offline .deb packages (Ubuntu 24.04 + Debian 12)..."
	@./packaging/deb/build-deb-offline.sh --verify-reproducible

qa-lab:
	@echo "🧪 [ops-11x | 11X] Running offline trimodal lab and qa-11x-hub dogfooding..."
	@./scripts/run-ops-lab.sh

qa-ci: qa-lint qa-unit qa-spec
	@echo "✅ [ops-11x | 11X] CI parity (lint + unit + spec) certified."

certify:
	@./.agents/scripts/certify_task_completion.sh

qa-all: qa-lint qa-unit qa-mutation qa-deb qa-lab qa-spec
	@echo "✅ [ops-11x | 11X] Full offline pipeline completed."

clean-cache:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down --remove-orphans >/dev/null 2>&1 || true

clean: clean-cache
	@./scripts/limpieza.sh

qa-clean: clean
