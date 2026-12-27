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
2. **`VictoriaMetrics` (`/metrics`):** Recolecta `bifrost:8085/metrics` sobre la red interna de Docker (`prometheus-scrape.yml`).
3. **Secretos (`OPS-ZERO-CLEARTEXT-SECRETS-01`):** Inyecta `BIFROST_PROVIDER_API_KEY` y `BIFROST_TEAM_KEY_*` estrictamente desde `SOPS + age` / archivos `0600` en `/etc/ops-11x/secrets/` en tiempo de ejecución (sintaxis `env.VAR`); llaves en texto plano o ausencia de tope presupuestario fallan `OPS-AI-003`.
