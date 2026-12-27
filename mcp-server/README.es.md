<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-ops-11x` — Servidor MCP de Solo Lectura y Compuertas para `ops-11x`

> 🌐 **Idioma:** [🇬🇧 Read in English (Canonical)](README.md) · **Español (Espejo 1:1)** · 📚 **[Documentación Completa (`docs-11x`)](https://docs-11x.tecnoconsultores.net/es/mcp/ops-11x-tools/)**

Adaptador MCP ligero en TypeScript (`@modelcontextprotocol/sdk` + `zod`) que expone el techo congelado de **`9/9` herramientas** de [`tecno-consultores/ops-11x`](https://github.com/tecno-consultores/ops-11x) (`v2.1.0`) por `stdio` bajo **`OPS-DEPLOY-GATE-01`** (cero SSH en vivo, cero `tofu apply` y cero mutaciones autónomas en producción).

## Cómo Funciona (Adaptador Ligero → Motor Python `ops-11x`)

`@sinfallas/mcp-ops-11x` **no duplica** las reglas de infraestructura en TypeScript. Valida los parámetros y rutas del workspace (`OPS11X_WORKSPACE_ROOTS`, `SEC-PATH-01`) y delega la ejecución mediante `engineBridge.ts` (cero shell, lista blanca estricta de 9 módulos, `QA_OFFLINE=1`) al motor Python stdlib puro [`ops-11x`](https://pypi.org/project/ops-11x/).

```text
Agente IA / IDE  ──(stdio MCP)──▶  @sinfallas/mcp-ops-11x (Node/TS)  ──(async execFile)──▶  ops-11x (motor Python PyPI)
```

### Prerrequisito y Resolución Automática de Python (`v1.0.3+`)

Instala el motor Python stdlib una sola vez en la misma máquina (`Python >= 3.12`, cero dependencias externas):

```bash
uv tool install ops-11x
# o:
pip install ops-11x
```

`engineBridge.ts` resuelve el intérprete Python automáticamente en este orden determinista:
1. Variable de entorno **`OPS11X_PYTHON_BIN`** (ruta explícita al intérprete).
2. **Checkout local del monorepo** (cuando existe `engine/__init__.py` junto a `mcp-server/`).
3. **Binario `ops-11x` en `PATH`** (lee el shebang de entornos aislados creados con `uv tool install ops-11x` o `pipx`).
4. **Fallback a `python3`** del sistema (`pip install ops-11x`).

## Uso Rápido

```bash
# Inspeccionar el catálogo congelado de 9 tools, diagnosticar instalación o actualizar
npx -y @sinfallas/mcp-ops-11x --json
npx -y @sinfallas/mcp-ops-11x doctor --live --json
npx -y @sinfallas/mcp-ops-11x upgrade --cache-only --dry-run --json
npx -y @sinfallas/mcp-ops-11x --version

# Iniciar servidor MCP por stdio acotado a workspaces aprobados
OPS11X_WORKSPACE_ROOTS="/ruta/a/cliente-ops" \
  npx -y @sinfallas/mcp-ops-11x --stdio
```

### Ejemplo de Configuración en Cliente MCP

```json
{
  "mcpServers": {
    "ops-11x": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-ops-11x", "--stdio"],
      "env": {
        "OPS11X_WORKSPACE_ROOTS": "/ruta/a/cliente-ops"
      }
    }
  }
}
```

## Catálogo Congelado `9/9` Tools MCP (`tools/list <= 6 KB`)

| Tool | Modo | Propósito |
| :--- | :--- | :--- |
| `inspect_infra_topology` | Solo Lectura | Valida `client-topology.yml` frente al esquema `v2.0` (compat `v1.0`) y resuelve `provisioner` |
| `audit_infra_hardening` | Solo Lectura | Audita Compose/Dockerfiles/GitLab/GitHub/K8s/IA/Greenmask/Obs → `SARIF 2.1.0` redactado (`SEC-06`) |
| `analyze_plan_blast_radius` | Solo Lectura | Clasifica planes OpenTofu Cloud, Compose y Squawk PG17 (`LOW..DESTRUCTIVE`) |
| `evaluate_deploy_gate` | Compuerta RO | Emite veredicto `GO` / `NO_GO` validando respaldos, `@sha256:` `N-1` y atestaciones QA-11X opcionales |
| `generate_release_runbook` | Plan / Runbook | Emite comandos humanos seguros (`ssh_forced_command`), referencia DEB822 y rollback `< 15s` |
| `verify_dr_backup_restore` | Solo Lectura | Verifica SLA y paridad SHA-256 del simulacro semanal aislado DR de PostgreSQL 17 |
| `audit_live_drift` | Deriva RO | Audita deriva TLS/OSHP con guardia anti-SSRF pre-DNS RFC1918 por defecto |
| `bootstrap_or_merge_ops` | Scaffold Local Opt-In | Previsualiza (`dry_run=true`) o genera pipelines dual-forge (`gitlab_ci`/`github_actions`, `standalone`/`include`) (`confirm_local_write=true`, 0 sobrescrituras) |
| `verify_live_deployment` | Verificación RO | Comprobación post-despliegue de lazo cerrado (`engine.verify_deploy`: contenedores, TLS/OSHP, puertos, recibo PBS/Restic) |

## Licencia

Distribuido bajo la [Licencia MIT](https://github.com/tecno-consultores/ops-11x/blob/main/LICENSE). Copyright © 2026 Tecno Consultores.
