<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `ai-gateway/` — Gateway Soberano Opt-In de LLM y MCP (`Ollama` + `Bifrost`, Cero `LiteLLM`)

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)**

`blueprints/ai-gateway/` despliega un gateway opcional soberano de inferencia IA y MCP para clientes que requieren inferencia LLM local *air-gapped*, control presupuestario multi-proveedor, telemetría Prometheus `/metrics` para `VictoriaMetrics` y custodia estricta de secretos con `SOPS + age`.

## Decisión Arquitectónica: `Ollama` (MIT) + `Bifrost` (Go, Apache-2.0)

- **`Ollama` (MIT):** Motor local *air-gapped* de LLMs ejecutando non-root (`read_only: true`, `cap_drop: [ALL]`, loopback `127.0.0.1:11434`, red `ai_internal` `internal: true`, tmpfs `/tmp` con `exec` y healthcheck `ollama list`).
- **`Bifrost` (`maximhq/bifrost:v2.9.2`, Go, Apache-2.0):** Gateway ligero multi-proveedor de LLM y MCP configurado con el esquema oficial `bifrost-config.json` (`env.VAR`, `governance.virtual_keys`, `governance.budgets`, `APP_PORT=8085`, `/app/data`), failover automático y métricas Prometheus `/metrics` (`127.0.0.1:8085`).
- **`LiteLLM Proxy` Excluido Permanentemente (`OPS-AI-001`):** Tras compromisos de cadena de suministro en PyPI 2026, vulnerabilidades CISA KEV de autorización/lectura de archivos y requisitos comerciales `enterprise/`, cualquier imagen, servicio o `LITELLM_MASTER_KEY` de `LiteLLM` queda bloqueado mecánicamente por `OPS-AI-001`.

## Integración con `qa-11x` (`ai-evals/`) y `observability-lite/`

1. **`qa-11x` (`ai-evals/` y `qa-11x-bench`):** Apunta los perfiles de evaluación al gateway interno sobre LAN/VPN privada:
   ```bash
   export OLLAMA_BASE_URL="http://127.0.0.1:11434"
   export BIFROST_BASE_URL="https://ai.<client-domain>/v1"
   ```
2. **Conectividad de Red con `Traefik` y `VictoriaMetrics` (`/metrics`):** `docker-compose.ai.yml` incluye redes autocontenidas `ai_internal` (`internal: true`) y `ai_egress` más loopback `127.0.0.1:8085:8085` para que `docker compose config` valide de forma independiente. Al enrutar mediante `Traefik` (`traefik-ai-route.yml` -> `http://bifrost:8085`) o recolectar `bifrost:8085/metrics` desde `VictoriaMetrics` (`prometheus-scrape.yml.template`), conecta `bifrost` a la red compartida `external: true` del proxy/observabilidad mediante un archivo Compose override del host.
3. **Secretos (`OPS-ZERO-CLEARTEXT-SECRETS-01`):** Inyecta `BIFROST_PROVIDER_API_KEY` y `BIFROST_TEAM_KEY_*` estrictamente desde `SOPS + age` / archivos `0600` en `/etc/ops-11x/secrets/` en tiempo de ejecución (sintaxis `env.VAR`); `OLLAMA_LOCAL_KEY` usa por defecto `ollama-local` para compatibilidad con Ollama *air-gapped* y puede sobreescribirse desde el mismo archivo de secretos. Llaves en texto plano o ausencia de tope presupuestario fallan `OPS-AI-003`.
4. **Runtime Local del Cliente MCP `stdio` (`bifrost-config.json`):** `bifrost-config.json` fija `/usr/local/bin/mcp-ops-11x --stdio` (nunca `npx -y` sin fijar en ejecución). Habilitar el cliente MCP `stdio` local requiere una imagen derivada de Bifrost o un runtime de host que incluya Node.js + Python 3.12+ + `@sinfallas/mcp-ops-11x@2.1.0` preinstalado (`npm install -g --ignore-scripts @sinfallas/mcp-ops-11x@2.1.0`) y `ops-11x==2.1.0`, ya que la imagen base `maximhq/bifrost` no incluye Node.js ni Python.
