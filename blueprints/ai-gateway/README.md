<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `ai-gateway/` — Opt-In Sovereign LLM & MCP Gateway (`Ollama` + `Bifrost`, Zero `LiteLLM`)

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md)

`blueprints/ai-gateway/` deploys an optional sovereign AI inference and MCP gateway for clients requiring local *air-gapped* LLM inference, multi-provider budget enforcement, Prometheus `/metrics` telemetry for `VictoriaMetrics`, and strict SOPS+age secret custody.

## Architectural Decision: `Ollama` (MIT) + `Bifrost` (Go, Apache-2.0)

- **`Ollama` (MIT):** Air-gapped local LLM runtime running non-root (`read_only: true`, `cap_drop: [ALL]`, `127.0.0.1:11434` loopback + `ai_internal` `internal: true` network + `/tmp` `exec` tmpfs + `ollama list` healthcheck).
- **`Bifrost` (`maximhq/bifrost:v2.9.2`, Go, Apache-2.0):** Lightweight multi-provider LLM & MCP gateway configured via official `bifrost-config.json` (`env.VAR` references, `governance.virtual_keys`, `governance.budgets`, `APP_PORT=8085`, `/app/data`), automatic failover, and Prometheus `/metrics` (`127.0.0.1:8085`).
- **`LiteLLM Proxy` Permanently Excluded (`OPS-AI-001`):** Following 2026 PyPI supply-chain compromises, CISA KEV authorization/file-read vulnerabilities, and commercial `enterprise/` licensing requirements, any `LiteLLM` image, service, or `LITELLM_MASTER_KEY` is mechanically blocked by `OPS-AI-001`.

## Integration with `qa-11x` (`ai-evals/`) & `observability-lite/`

1. **`qa-11x` (`ai-evals/` & `qa-11x-bench`):** Point evaluation profiles at the internal gateway over private LAN/VPN:
   ```bash
   export OLLAMA_BASE_URL="http://127.0.0.1:11434"
   export BIFROST_BASE_URL="https://ai.<client-domain>/v1"
   ```
2. **`Traefik` & `VictoriaMetrics` Network Reachability (`/metrics`):** `docker-compose.ai.yml` ships self-contained `ai_internal` (`internal: true`) and `ai_egress` networks plus loopback `127.0.0.1:8085:8085` so `docker compose config` validates cleanly standalone. When routing through `Traefik` (`traefik-ai-route.yml` -> `http://bifrost:8085`) or scraping `bifrost:8085/metrics` from `VictoriaMetrics` (`prometheus-scrape.yml.template`), attach the shared `external: true` proxy/observability network to `bifrost` via a host Compose override file.
3. **Secrets (`OPS-ZERO-CLEARTEXT-SECRETS-01`):** Inject `BIFROST_PROVIDER_API_KEY` and `BIFROST_TEAM_KEY_*` strictly from `SOPS + age` / `0600` `/etc/ops-11x/secrets/` env files at runtime (`env.VAR` syntax); `OLLAMA_LOCAL_KEY` defaults to `ollama-local` for air-gapped Ollama compatibility and may be overridden via the same secrets file. Cleartext keys or missing spending caps fail `OPS-AI-003`.
4. **Local `stdio` MCP Client Runtime (`bifrost-config.json`):** `bifrost-config.json` pins `/usr/local/bin/mcp-ops-11x --stdio` (never unpinned `npx -y` at runtime). Enabling the local `stdio` MCP client requires a derived Bifrost image or host runtime bundling Node.js + Python 3.12+ + pre-installed `@sinfallas/mcp-ops-11x@2.1.0` (`npm install -g --ignore-scripts @sinfallas/mcp-ops-11x@2.1.0`) and `ops-11x==2.1.0`, since the stock `maximhq/bifrost` container does not bundle Node.js or Python.
