# Feature Spec: Milestone 4 (`v0.4.0` → `v1.0.0` Freeze) — `k8s-helm/`, Sovereign `ai-gateway/` (`Ollama`+`Bifrost`), Fleet Sync Manifest & `v1.0.0` Suite Freeze

- **Spec-ID:** SPEC-V040-K8S-AI-V100
- **Status:** DRAFT
- **Origin:** FORWARD
- **Scope:** `schemas/`, `blueprints/k8s-helm/`, `blueprints/ai-gateway/`, `blueprints/ansible-semaphore/`, `engine/`, `docker/base-ops-11x/`, `contracts/`, `CONTRACTS.{md,es.md}`, `docs/guides/`, `mcp-server/`, `tests/lab/`, `scripts/`, `architecture/`, `skills/`
- **Updated:** 2026-12-16

## 1. Requirements (EARS)

### A. Final Strictly Additive `client-topology` Schema `"1.0"` Extension

- **REQ-059** `[MUST]` (`Event-driven`): WHEN validating a `client-topology` document (`schema_version == "1.0"`), THE SYSTEM SHALL accept optional additive root objects `kubernetes` (`enabled` boolean, `distro` enum `["k3s", "kubeadm", "eks", "aks"]`, `gitops_engine` enum `["argocd", "flux", "none"]`, `pod_security_standard` constant `"restricted"`, `ingress_class` enum `["traefik", "nginx"]`) and `ai_gateway` (`enabled` boolean, `local_runtime` enum `["ollama", "none"]`, `gateway_engine` enum `["bifrost", "none"]`, `sops_secrets_encrypted` constant `true`, `metrics_enabled` boolean, `require_budget_caps` constant `true`), PLUS additive node roles `"k8s_control"`, `"k8s_worker"`, and `"ai_gateway"`, WHILE preserving 100% backward compatibility with `v0.1.0`–`v0.3.0` topologies and failing closed (`exit != 0`) on `null`, unknown fields, unhashable types, `"litellm"`, or relaxed Pod Security values (`privileged`/`baseline`).

### B. Optional Layer 2 Cloud-Native Blueprints (`blueprints/k8s-helm/`)

- **REQ-060** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide hardened Helm v2 chart `blueprints/k8s-helm/charts/ops11x-app/` (`Chart.yaml`, `values.yaml`, `templates/{namespace,deployment,service,networkpolicy,ingress,pdb}.yaml`, and `tests/hardening_test.yaml`) enforcing Kubernetes Pod Security Admission `restricted` labels (`pod-security.kubernetes.io/enforce: restricted`), mandatory `@sha256:` image digest pinning (`0` `:latest` tags), non-root `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type: RuntimeDefault`, explicit CPU/memory limits, default-deny `NetworkPolicy`, and TLS + OSHP `Ingress`.
- **REQ-061** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide GitOps promotion templates under `blueprints/k8s-helm/gitops/` (`argocd-application.yaml` and `flux-helmrelease.yaml`) and `blueprints/k8s-helm/README.md` (documenting offline `kubeconform` and `helm unittest` verification) with pinned Git revisions and strictly manual production sync/promotion gates (zero unattended `automated.selfHeal: true` or auto-prune on production per `OPS-DEPLOY-GATE-01`).

### C. Opt-In Sovereign `ai-gateway/` (`Ollama` + `Bifrost`, Zero `LiteLLM`)

- **REQ-062** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide `blueprints/ai-gateway/` (`docker-compose.ai.yml`, `bifrost-config.json`, `traefik-ai-route.yml`, `README.md`) deploying MIT `Ollama` and Apache-2.0 Go `Bifrost` pinned by `@sha256:` digests, non-root `user:`, `read_only: true`, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, explicit `mem_limit`, Docker `internal: true` inter-service networking, loopback-only bindings (`127.0.0.1:11434` and `127.0.0.1:8085`), `0` `/var/run/docker.sock` mounts, `0` `LiteLLM` references, SOPS-safe `${...}` provider key placeholders, mandatory positive `budget_usd_monthly` caps, internal `/metrics` telemetry for `VictoriaMetrics`, and Traefik TLS + OSHP + rate-limit + allowlist routing.
- **REQ-063** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide Ansible/Semaphore role `blueprints/ansible-semaphore/roles/ai_gateway/` (`defaults/main.yml`, `tasks/main.yml`, `templates/ai-gateway-compose.yml.j2`, wired conditionally in `site.yml`) installing SOPS-decrypted gateway credentials with `no_log: true`, rejecting wildcard `0.0.0.0`/`::` binds, and explicitly blocking `"litellm"` as gateway engine.

### D. Pure Python 3.15 Stdlib `OPS-K8S-*` & `OPS-AI-*` Auditors (`engine/`)

- **REQ-064** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL implement `engine/_topology_m4.py`, `engine/_k8s_rules.py`, and `engine/_ai_rules.py` (wired into `engine/_topology_schema.py`, `engine/inspect_topology.py`, and `engine/audit_hardening.py`) using exclusively the Python 3.15 standard library (`dependencies = []`), passing `mypy --strict`, Radon cyclomatic complexity `CC <= 5`, Radon maintainability index Grade `A`, Bandit `0` findings, `>= 95%` branch coverage, and `mutmut` `MSI >= 80%` across all security auditor modules.
- **REQ-065** `[MUST]` (`Unwanted`): IF a Kubernetes/Helm manifest violates Pod Security `restricted` (`privileged: true`, `runAsNonRoot != true`, `runAsUser == 0`, `allowPrivilegeEscalation != false`, `readOnlyRootFilesystem != true`, missing `capabilities.drop: [ALL]`, `hostNetwork`/`hostPID`/`hostIPC: true`, or `pod-security.kubernetes.io/enforce: privileged|baseline`), uses an unpinned/`:latest` image or omits container resource limits, OR enables unattended `automated` ArgoCD/Flux production sync (`selfHeal: true`/`prune: true` or `suspend != true` on production Flux `HelmRelease`) THEN THE SYSTEM SHALL emit `OPS-K8S-001`, `OPS-K8S-002`, or `OPS-K8S-003` in valid **SARIF 2.1.0 (`R6` + `SEC-06` redacted)** with exit code `!= 0`.
- **REQ-066** `[MUST]` (`Unwanted`): IF an infrastructure or AI gateway manifest deploys or references banned `LiteLLM` (`litellm`, `ghcr.io/berriai/litellm`, `LITELLM_MASTER_KEY`), exposes AI inference/gateway ports (`11434`, `8085`, `4000`) on `0.0.0.0`/wildcard or `network_mode: host`, OR embeds cleartext AI provider API keys outside `${...}` / `ENC[AES256_GCM,...]` or omits a positive `budget_usd_monthly > 0` cap in `bifrost-config.json` THEN THE SYSTEM SHALL emit `OPS-AI-001`, `OPS-AI-002`, or `OPS-AI-003` in valid **SARIF 2.1.0 (`R6` + `SEC-06` redacted)** with exit code `!= 0` and `0` raw API keys echoed in SARIF output.

### E. Fleet-Sync Entry, `v1.0.0` Contract Freeze, Bilingual Guides & Suite Graduation

- **REQ-067** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide self-contained `docker/base-ops-11x/fleet-manifest-entry.json` strictly conforming to the `qa-11x-fleet-sync` `"1.0"` entry contract (`id: "base-ops-11x"`, `group: "ops-11x"`, `repo: "sinfallas/base-ops-11x"`, `required_platforms: ["linux/amd64", "linux/arm64"]`, `require_non_root: true`, `trivy_gate: {max_high: 0, max_critical: 0}`, and `runtime_probes` validating all embedded static binaries) while keeping sibling `qa-11x*` repositories strictly untouched (`0` external writes).
- **REQ-068** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL publish the frozen `v1.0.0` contracts ledger (`CONTRACTS.md` & `CONTRACTS.es.md` in 1:1 EN/ES parity) and machine-verifiable `contracts/v1.0.0-freeze.json` pinning exact SHA-256 checksums of all 4 frozen JSON schemas (`schemas/*.schema.json`), `docker/base-ops-11x/fleet-manifest-entry.json`, and the frozen **`8/8` MCP tool catalog** (`OPS11X_MCP_TOOL_NAMES`, `MAX_ALLOWED_MCP_TOOLS === 8`), graduating package and engine versions to **`1.0.0`**.
- **REQ-069** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL publish comprehensive bilingual integration guides (`docs/guides/integration-guide.md` & `docs/guides/integration-guide.es.md` in strict 1:1 EN/ES parity) documenting standalone usage, bidirectional `qa-11x` frozen contract integration (`pr_verdict_attestation.json`, `fleet.lock.json`, `SARIF 2.1.0`, `CALM`), multi-provider onboarding (`Proxmox`/`AWS`/`Azure`/`ssh_existing`), manual Launchpad.net `.deb` packaging, `Greenmask`, `observability-lite`, `k8s-helm`, and `ai-gateway`.
- **REQ-070** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL preserve the frozen **`8/8` MCP ceiling** verified via real SDK `InMemoryTransport` tests (`>= 95%` coverage), extend `tests/lab/` and `scripts/run-ops-lab.sh` with Milestone 4 nominal (`nominal-k8s-ai-gateway/`) and degraded (`OPS-K8S-001..003`, `OPS-AI-001..003`) fixtures with `0` Trivy HIGH/CRITICAL findings, update `architecture/ops-11x.calm.json` (`16` nodes, `16` relationships, `5` controls passing `validate_calm_architecture`), `skills/ops-11x-architect/SKILL.md`, `Makefile` (`qa-spec` across `v010`–`v040`), and bilingual graduation docs (`README.{md,es.md}`, `TESTING.{md,es.md}`, `ROADMAP.{md,es.md}`, `CHANGELOG.{md,es.md}` cutting `[1.0.0]`).

## 2. Out of Scope (Anti-YAGNI)

- Deploying or supporting `LiteLLM Proxy` (permanently excluded per 2026 supply-chain/CISA KEV findings and commercial licensing).
- Writing to or mutating sibling repositories (`qa-11x-fleet-sync`, `qa-11x-ecosystem`, `qa-testing-blueprints`, etc.).
- Expanding `@sinfallas/mcp-ops-11x` beyond the frozen `8/8` strictly read-only/plan/gate MCP tool ceiling or executing live `kubectl apply` / `helm upgrade` / `tofu apply` / SSH mutations (`OPS-DEPLOY-GATE-01`).
- Unattended production GitOps auto-sync (`selfHeal: true`) bypassing human manual promotion gates.

## 3. Contracts & Behavioral Invariants

- **`v1.0.0` Freeze Immutability:** Every frozen schema in `schemas/*.schema.json`, `docker/base-ops-11x/fleet-manifest-entry.json`, and the `8/8` MCP tool list matches the exact SHA-256 recorded in `contracts/v1.0.0-freeze.json`, verified mechanically by both Python and TypeScript unit suites.
- **Pod Security `restricted` Default:** Every Kubernetes/Helm template under `blueprints/k8s-helm/` enforces `restricted` Pod Security Admission, non-root `readOnlyRootFilesystem: true`, `cap_drop: [ALL]`, `@sha256:` pinning, and default-deny `NetworkPolicy`.
- **Sovereign AI Security:** `blueprints/ai-gateway/` ships exclusively MIT `Ollama` + Apache-2.0 Go `Bifrost`, zero `LiteLLM`, zero `0.0.0.0` bindings, mandatory spending caps, and `SEC-06` redacted auditing (`0` raw keys leaked).

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-059 | MUST | PENDING | TBD | TBD | Additive kubernetes & ai_gateway schema v1.0 |
| REQ-060 | MUST | PENDING | TBD | TBD | Hardened Helm v2 chart (Pod Security restricted) |
| REQ-061 | MUST | PENDING | TBD | TBD | Manual-gate ArgoCD & Flux GitOps manifests |
| REQ-062 | MUST | PENDING | TBD | TBD | Sovereign ai-gateway (Ollama + Bifrost, 0 LiteLLM) |
| REQ-063 | MUST | PENDING | TBD | TBD | Ansible ai_gateway role (SOPS no_log, 0 wildcard) |
| REQ-064 | MUST | PENDING | TBD | TBD | Pure Python 3.15 stdlib quality bar & MSI >= 80% |
| REQ-065 | MUST | PENDING | TBD | TBD | OPS-K8S-001..003 SARIF SEC-06 auditor |
| REQ-066 | MUST | PENDING | TBD | TBD | OPS-AI-001..003 LiteLLM/exposure/budget auditor |
| REQ-067 | MUST | PENDING | TBD | TBD | Self-contained fleet-manifest-entry.json (0 sibling writes) |
| REQ-068 | MUST | PENDING | TBD | TBD | Frozen v1.0.0 contracts ledger & SHA-256 freeze |
| REQ-069 | MUST | PENDING | TBD | TBD | Bilingual EN/ES integration guides |
| REQ-070 | MUST | PENDING | TBD | TBD | Preserved 8/8 MCP, M4 lab, CALM 16 nodes & v1.0.0 docs |
