# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: qa-lint qa-unit qa-integration qa-helm qa-mutation qa-ci qa-payloads qa-dr qa-tofu qa-lab qa-lab-image build-base-image qa-live-compose qa-spec validate-calm certify qa-all clean-cache clean qa-clean

COMPOSE_FILE ?= docker-compose.qa.yml
PROJECT_DIR ?= $(CURDIR)
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
QA_OFFLINE ?= 1
QA_SKIP_EXTRA_IMAGES ?= 0
QA11X_CERTIFY_ARGS ?= --offline
COMPOSE_PARALLEL_LIMIT := 1
QA_MAX_CONCURRENT_CONTAINERS := 1
export QA_UID QA_GID QA_OFFLINE COMPOSE_PARALLEL_LIMIT QA_MAX_CONCURRENT_CONTAINERS

COMPOSE_RUN = docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)"

qa-lint:
	@echo "🔍 [ops-11x | 11X] Running serialized Rule Zero linters (Secrets, Python, Governance, TypeScript+ESLint, Bash, Actionlint)..."
	@./scripts/verificar-secretos.sh
	@$(COMPOSE_RUN) qa-python bash -euo pipefail -c '\
		if [ -d engine ]; then \
			ruff check engine/ tests/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py scripts/run_ops_lab_scenarios.py mutmut_gates.py && \
			ruff format --check engine/ tests/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py scripts/run_ops_lab_scenarios.py mutmut_gates.py && \
			mypy --strict --cache-dir=/tmp/mypy-cache engine/ tests/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py scripts/run_ops_lab_scenarios.py mutmut_gates.py && \
			cc_out="$$(radon cc --min B engine/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py scripts/run_ops_lab_scenarios.py mutmut_gates.py)" && test -z "$$cc_out" && \
			mi_out="$$(radon mi --min B engine/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py scripts/run_ops_lab_scenarios.py mutmut_gates.py)" && test -z "$$mi_out" && \
			bandit -c pyproject.toml -q -r engine/ scripts/check_governance.py scripts/_governance_specs.py scripts/run-bash-kcov.py scripts/run_ops_lab_scenarios.py mutmut_gates.py; \
		fi && \
		python3 scripts/check_governance.py --workspace /app --json'
	@./scripts/run-qa11x-cli.sh audit --mode security --project-path /app --fail-on high
	@$(COMPOSE_RUN) qa-node bash -euo pipefail -c '\
		if [ -f mcp-server/tsconfig.json ]; then \
			tsc --noEmit -p mcp-server/tsconfig.json && \
			tsc -p mcp-server/tsconfig.json && \
			node scripts/lint-mcp-ts.mjs && \
			eslint --config mcp-server/eslint.config.mjs "mcp-server/dist/src/**/*.js"; \
		fi'
	@$(COMPOSE_RUN) qa-bash bash -euo pipefail -c '\
		shopt -s nullglob; \
		scripts_list=(packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate packaging/deb-payloads/ops-11x-target-host/scripts/deploy-gate-exec packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-host-init packaging/deb-payloads/ops-11x-target-host/scripts/ops-11x-restic-backup packaging/deb-payloads/ops-11x-runner-host/scripts/ops-11x-runner-register packaging/deb-payloads/*/scripts/postinst.sh scripts/*.sh); \
		if [ "$${#scripts_list[@]}" -gt 0 ]; then \
			shellcheck -x "$${scripts_list[@]}" && \
			shfmt -i 2 -ci -d "$${scripts_list[@]}"; \
		fi'
	@if [ "$(QA_SKIP_EXTRA_IMAGES)" != "1" ]; then \
		docker compose --profile extra-qa --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-actionlint -shellcheck= .github/workflows/*.yml blueprints/github-cd-workflows/*.yml; \
	else \
		echo "SKIP (QA_SKIP_EXTRA_IMAGES=1): actionlint skipped locally"; \
	fi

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

qa-integration:
	@echo "🔗 [ops-11x | 11X] Running real-world chained integration tests (Compose config, TLS loopback, Cosign, end-to-end chains)..."
	@tmp_env="$$(mktemp)" && trap 'rm -f "$${tmp_env}"' EXIT && printf 'LABELS=self-hosted,linux,x64,demo-lan\n' > "$${tmp_env}" && \
	for f in \
		blueprints/compose-prod/docker-compose.prod.template.yml \
		blueprints/observability-lite/docker-compose.obs.yml \
		blueprints/ai-gateway/docker-compose.ai.yml \
		packaging/deb-payloads/ops-11x-target-host/files/single-host-runner.compose.yml.template \
		packaging/deb-payloads/ops-11x-runner-host/files/github-runner.compose.yml.template; do \
		OPS11X_RUNNER_ENV_FILE="$${tmp_env}" \
		OPS11X_APP_SLUG="demo-app" \
		OPS11X_APP_IMAGE_REPO="ghcr.io/example/app" \
		OPS11X_IMAGE_DIGEST="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
		OPS11X_PG_PASSWORD_FILE="/etc/ops-11x/secrets/pg_pass" \
		OPS11X_KEYDB_ACL_FILE="/etc/ops-11x/secrets/users.acl" \
		OPS11X_KEYDB_HEALTH_PASS_FILE="/etc/ops-11x/secrets/keydb_health_pass" \
		POSTGRES_USER="ops11x" POSTGRES_DB="ops11x" \
		GLITCHTIP_SECRET_KEY="placeholder" GLITCHTIP_DOMAIN="https://glitchtip.internal.invalid" \
		GLITCHTIP_DATABASE_URL="postgres://glitchtip:placeholder@postgres:5432/glitchtip" \
		BESZEL_APP_URL="https://beszel.internal.invalid" \
		BIFROST_PROVIDER_API_KEY="placeholder" BIFROST_TEAM_KEY_ENG="placeholder" \
		docker compose -f "$$f" config -q; \
	done
	@$(COMPOSE_RUN) qa-python bash -euo pipefail -c '\
		if [ -d tests/integration ]; then \
			pytest -q --tb=short -o addopts="-p no:deepeval --import-mode=importlib --strict-markers" tests/integration; \
		fi'
	@docker compose --profile ops-tools --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-ops-tools -c '\
		set -euo pipefail; \
		work="/tmp/cosign-int-$$$$"; mkdir -p "$$work"; trap "rm -rf $$work" EXIT; \
		cd "$$work"; \
		COSIGN_PASSWORD="" cosign generate-key-pair >/dev/null 2>&1; \
		cosign signing-config create --out signing-config.json >/dev/null 2>&1; \
		printf "{\"schema_version\":\"1.0\",\"images\":[{\"id\":\"demo\",\"repo\":\"ghcr.io/example/demo\",\"digest\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"certified\":true}]}\n" > fleet.lock.json; \
		COSIGN_PASSWORD="" cosign sign-blob --yes --signing-config signing-config.json --key cosign.key --bundle fleet.lock.json.cosign.bundle fleet.lock.json >/dev/null 2>&1; \
		cosign verify-blob --insecure-ignore-tlog --key cosign.pub --bundle fleet.lock.json.cosign.bundle fleet.lock.json >/dev/null 2>&1; \
		PYTHONPATH=/app python3 -c "import json; from pathlib import Path; from engine._deploy_cosign import validate_cosign_doc; p=Path(\"fleet.lock.json\"); b=json.loads(Path(\"fleet.lock.json.cosign.bundle\").read_text()); assert validate_cosign_doc(b, p.read_bytes(), \"fleet.lock.json.cosign.bundle\") is None; assert validate_cosign_doc(b, p.read_bytes() + b\" \", \"fleet.lock.json.cosign.bundle\") is not None"; \
		echo "COSIGN_REAL_VERIFY_PASS"'

qa-helm:
	@echo "⎈ [ops-11x | 11X] Running real Helm strict lint, template, kubeconform, and helm-unittest checks..."
	@if [ "$(QA_SKIP_EXTRA_IMAGES)" != "1" ]; then \
		tmp_manifest="$$(mktemp)"; \
		trap 'rm -f "$${tmp_manifest}"' EXIT; \
		docker compose --profile extra-qa --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" --entrypoint sh qa-helm -c '\
			set -eu; \
			cp -r /app/blueprints/k8s-helm/charts/ops11x-app /tmp/chart; \
			helm lint /tmp/chart --strict; \
			helm unittest /tmp/chart'; \
		docker compose --profile extra-qa --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" --entrypoint sh qa-helm -c '\
			set -eu; \
			cp -r /app/blueprints/k8s-helm/charts/ops11x-app /tmp/chart; \
			helm template rel-check /tmp/chart -n prod-check' > "$${tmp_manifest}"; \
		if [ -n "$${QA_KUBECONFORM_SCHEMAS_DIR:-}" ] && [ -d "$${QA_KUBECONFORM_SCHEMAS_DIR}" ]; then \
			docker compose --profile extra-qa --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-kubeconform -strict -ignore-missing-schemas -schema-location '/schemas/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json' -summary < "$${tmp_manifest}"; \
		elif [ "$(QA_OFFLINE)" = "0" ]; then \
			docker run --rm --restart=no --read-only --cap-drop=ALL --security-opt no-new-privileges:true --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m -u "$(QA_UID):$(QA_GID)" -i ghcr.io/yannh/kubeconform:v0.7.0@sha256:85dbef6b4b312b99133decc9c6fc9495e9fc5f92293d4ff3b7e1b30f5611823c -strict -ignore-missing-schemas -summary < "$${tmp_manifest}"; \
		else \
			echo "SKIP (QA_OFFLINE=1 without QA_KUBECONFORM_SCHEMAS_DIR): kubeconform schema check skipped offline"; \
		fi; \
	else \
		echo "SKIP (QA_SKIP_EXTRA_IMAGES=1): helm lint/unittest/kubeconform skipped locally"; \
	fi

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
	@echo "📦 [ops-11x | 11X] Verifying manual Launchpad.net .deb payloads, manifests, host syntax, and BATS/kcov..."
	@$(COMPOSE_RUN) qa-bash bash -euo pipefail -c 'python3 scripts/run-bash-kcov.py'
	@if [ "$(QA_SKIP_EXTRA_IMAGES)" != "1" ]; then \
		docker compose --profile extra-qa --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-host-syntax bash -euo pipefail -c '\
			t="/app/packaging/deb-payloads/ops-11x-target-host/files"; \
			r="/app/packaging/deb-payloads/ops-11x-runner-host/files"; \
			check_lines() { \
				local f="$$1" re="$$2" ln=""; \
				[ -f "$$f" ] || { echo "MISSING: $$f" >&2; exit 1; }; \
				while IFS= read -r ln || [ -n "$$ln" ]; do \
					[[ -z "$$ln" || "$$ln" =~ ^[[:space:]]*# ]] && continue; \
					[[ "$$ln" =~ $$re ]] || { echo "INVALID_LINE ($$f): $$ln" >&2; exit 1; }; \
				done < "$$f"; \
			}; \
			check_lines "$$t/10-ops-11x-cis.conf" "^[A-Za-z][A-Za-z0-9]+[[:space:]]+[^[:space:]].*$$"; \
			check_lines "$$t/90-ops-11x-deploy-gate.conf" "^[[:space:]]*[A-Za-z][A-Za-z0-9]+[[:space:]]+[^[:space:]].*$$"; \
			grep -qx "Match User ops-deploy" "$$t/90-ops-11x-deploy-gate.conf"; \
			check_lines "$$t/90-ops-11x-deploy-gate.sudoers" "^(Defaults:[a-z0-9_-]+[[:space:]]+(!?[a-z_]+(=(\"[^\"]+\"|[^[:space:]]+))?)|[a-z0-9_-]+[[:space:]]+ALL=[(][a-z0-9_:-]+[)][[:space:]]+NOPASSWD:[[:space:]]+/[A-Za-z0-9._/-]+)$$"; \
			if command -v visudo >/dev/null 2>&1; then visudo -cf "$$t/90-ops-11x-deploy-gate.sudoers" >/dev/null; fi; \
			check_lines "$$t/99-ops-11x-cis.conf" "^-?[a-z0-9_]+([.][a-z0-9_]+)+[[:space:]]*=[[:space:]]*[0-9]+$$"; \
			check_lines "$$t/ops-11x.tmpfiles.conf" "^d[[:space:]]+/[A-Za-z0-9._/-]+[[:space:]]+0[0-7]{3}[[:space:]]+[a-z0-9_-]+[[:space:]]+[a-z0-9_-]+[[:space:]]+-$$"; \
			sec_re="^[[](Unit|Service|Timer|Install)[]]$$"; \
			for u in "$$t/ops-11x-restic-backup.service" "$$t/ops-11x-restic-backup.timer" "$$r/ops-11x-github-runner.service"; do \
				[ -f "$$u" ] || { echo "MISSING: $$u" >&2; exit 1; }; \
				sec=""; \
				while IFS= read -r ln || [ -n "$$ln" ]; do \
					[[ -z "$$ln" || "$$ln" =~ ^[[:space:]]*[#\;] ]] && continue; \
					if [[ "$$ln" =~ $$sec_re ]]; then sec="$$ln"; continue; fi; \
					[ -n "$$sec" ] && [[ "$$ln" =~ ^[A-Za-z][A-Za-z0-9]*=.+$$ ]] || { echo "INVALID_UNIT ($$u): $$ln" >&2; exit 1; }; \
				done < "$$u"; \
				grep -qxF "[Unit]" "$$u"; \
				case "$$u" in \
					*.service) grep -qxF "[Service]" "$$u" && grep -q "^ExecStart=/" "$$u" ;; \
					*.timer) grep -qxF "[Timer]" "$$u" && grep -qxF "[Install]" "$$u" && grep -q "^OnCalendar=" "$$u" ;; \
				esac; \
			done; \
			echo "HOST_SYNTAX_PASS"'; \
	else \
		echo "SKIP (QA_SKIP_EXTRA_IMAGES=1): host syntax validation skipped locally"; \
	fi

qa-dr:
	@echo "🗄️  [ops-11x | 11X] Running serialized non-root disposable PG17 DR backup restore drill..."
	@mkdir -p "$(PROJECT_DIR)/.agents/.cache"
	@./scripts/run-dr-restore-drill.sh --output "$(PROJECT_DIR)/.agents/.cache/dr_restore_report.json"

qa-tofu:
	@echo "🏗️  [ops-11x | 11X] Running offline OpenTofu, TFLint, and Conftest OPA checks (sinfallas/base-ops-11x)..."
	@docker compose --profile ops-tools --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-ops-tools -c '\
		set -euo pipefail; \
		cp -r /app/blueprints/opentofu /tmp/opentofu-check; \
		tofu fmt -check -recursive /tmp/opentofu-check; \
		tofu -chdir=/tmp/opentofu-check/modules/inventory_output init -backend=false >/dev/null; \
		tofu -chdir=/tmp/opentofu-check/modules/inventory_output validate; \
		tofu -chdir=/tmp/opentofu-check/modules/inventory_output test; \
		tofu -chdir=/tmp/opentofu-check/modules/ssh_existing init -backend=false >/dev/null; \
		tofu -chdir=/tmp/opentofu-check/modules/ssh_existing validate; \
		mkdir -p /tmp/opentofu-check/tests-ssh; \
		cp /tmp/opentofu-check/tests/versions.tf /tmp/opentofu-check/tests/ssh_existing.tftest.hcl /tmp/opentofu-check/tests-ssh/; \
		tofu -chdir=/tmp/opentofu-check/tests-ssh init -backend=false >/dev/null; \
		tofu -chdir=/tmp/opentofu-check/tests-ssh test; \
		for mod in inventory_output ssh_existing aws azure; do \
			tflint --chdir="/tmp/opentofu-check/modules/$${mod}" --no-color; \
		done; \
		if [ "$${QA_OFFLINE:-1}" = "0" ]; then \
			for mod in aws azure; do \
				tofu -chdir="/tmp/opentofu-check/modules/$${mod}" init -backend=false >/dev/null; \
				tofu -chdir="/tmp/opentofu-check/modules/$${mod}" validate; \
			done; \
			tofu -chdir=/tmp/opentofu-check/tests init -backend=false >/dev/null; \
			tofu -chdir=/tmp/opentofu-check/tests test; \
		else \
			echo "SKIP (QA_OFFLINE=1): aws/azure provider init requires network or offline mirror"; \
		fi; \
		printf "{\"resource_changes\":[{\"address\":\"aws_instance.ok\",\"type\":\"aws_instance\",\"change\":{\"actions\":[\"create\"],\"after\":{\"metadata_options\":[{\"http_tokens\":\"required\"}],\"root_block_device\":[{\"encrypted\":true}]}}},{\"address\":\"aws_instance.old\",\"type\":\"aws_instance\",\"change\":{\"actions\":[\"delete\"],\"after\":null}},{\"address\":\"azurerm_postgresql_flexible_server.private_vnet\",\"type\":\"azurerm_postgresql_flexible_server\",\"change\":{\"actions\":[\"create\"],\"after\":{\"delegated_subnet_id\":\"/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet/subnets/pg\"}}},{\"address\":\"azurerm_mysql_flexible_server.disabled_public\",\"type\":\"azurerm_mysql_flexible_server\",\"change\":{\"actions\":[\"create\"],\"after\":{\"public_network_access_enabled\":false}}},{\"address\":\"aws_rds_cluster_instance.private\",\"type\":\"aws_rds_cluster_instance\",\"change\":{\"actions\":[\"create\"],\"after\":{\"publicly_accessible\":false}}}]}\n" > /tmp/opentofu-check/pos-plan.json; \
		conftest test --all-namespaces -p /tmp/opentofu-check/policies /tmp/opentofu-check/pos-plan.json; \
		printf "{\"resource_changes\":[{\"address\":\"azurerm_postgresql_flexible_server.omitted\",\"type\":\"azurerm_postgresql_flexible_server\",\"change\":{\"actions\":[\"create\"],\"after\":{\"name\":\"pg-omitted\"}}}]}\n" > /tmp/opentofu-check/neg-az-omitted.json; \
		printf "{\"resource_changes\":[{\"address\":\"azurerm_postgresql_flexible_server.pub\",\"type\":\"azurerm_postgresql_flexible_server\",\"change\":{\"actions\":[\"create\"],\"after\":{\"delegated_subnet_id\":\"/subscriptions/0000/subnets/pg\",\"public_network_access_enabled\":true}}}]}\n" > /tmp/opentofu-check/neg-az-public-true.json; \
		printf "{\"resource_changes\":[{\"address\":\"aws_rds_cluster_instance.pub\",\"type\":\"aws_rds_cluster_instance\",\"change\":{\"actions\":[\"create\"],\"after\":{\"publicly_accessible\":true}}}]}\n" > /tmp/opentofu-check/neg-rds-cluster-inst.json; \
		printf "{\"resource_changes\":[{\"address\":\"aws_security_group.pub_all\",\"type\":\"aws_security_group\",\"change\":{\"actions\":[\"create\"],\"after\":{\"ingress\":[{\"protocol\":\"all\",\"from_port\":0,\"to_port\":0,\"cidr_blocks\":[\"0.0.0.0/0\"]}]}}}]}\n" > /tmp/opentofu-check/neg-aws-sg-all.json; \
		for neg in /app/tests/lab/degraded/tfplan-*.json /tmp/opentofu-check/neg-*.json; do \
			if conftest test --all-namespaces -p /tmp/opentofu-check/policies "$$neg"; then echo "ERROR: expected Conftest denial for $$neg" >&2; exit 1; fi; \
		done'

qa-lab:
	@echo "🧪 [ops-11x | 11X] Running offline trimodal lab and qa-11x-hub dogfooding..."
	@./scripts/run-ops-lab.sh

qa-lab-image:
	@echo "🐳 [ops-11x | 11X] Running offline Docker image lab for sinfallas/base-ops-11x (--network none, non-root, 13 binaries, Trivy 0)..."
	@./scripts/run-image-lab.sh

build-base-image:
	@echo "🏗️  [ops-11x | 11X] Building and validating multi-arch sinfallas/base-ops-11x (linux/amd64,linux/arm64; no push)..."
	@./scripts/build-base-ops-11x.sh

qa-live-compose:
	@echo "🚀 [ops-11x | 11X] Running opt-in ephemeral Compose prod-template config check + non-root PG17 disposable drill..."
	@OPS11X_APP_IMAGE_REPO="ghcr.io/example/app" \
	OPS11X_IMAGE_DIGEST="sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" \
	OPS11X_PG_PASSWORD_FILE="/etc/ops-11x/secrets/pg_pass" \
	OPS11X_KEYDB_ACL_FILE="/etc/ops-11x/secrets/users.acl" \
	OPS11X_KEYDB_HEALTH_PASS_FILE="/etc/ops-11x/secrets/keydb_health_pass" \
	POSTGRES_USER="ops11x" POSTGRES_DB="ops11x" \
	docker compose -f blueprints/compose-prod/docker-compose.prod.template.yml config -q
	@mkdir -p "$(PROJECT_DIR)/.agents/.cache"
	@./scripts/run-dr-restore-drill.sh --output "$(PROJECT_DIR)/.agents/.cache/live_compose_pg17_smoke.json" --json >/dev/null

qa-ci: qa-lint qa-unit qa-integration qa-helm qa-payloads qa-spec
	@echo "✅ [ops-11x | 11X] CI parity (lint + unit + integration + helm + payloads + spec) certified."

certify:
	@./scripts/run-qa11x-cli.sh certify --project-path /app $(QA11X_CERTIFY_ARGS)

qa-all: qa-lint qa-unit qa-integration qa-helm qa-payloads qa-mutation qa-dr qa-tofu qa-lab qa-lab-image qa-spec certify
	@echo "✅ [ops-11x | 11X] Full offline pipeline completed."

clean-cache:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down --remove-orphans >/dev/null 2>&1 || true

clean: clean-cache
	@./scripts/limpieza.sh

qa-clean: clean
