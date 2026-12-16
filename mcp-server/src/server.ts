// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-022, REQ-038, REQ-039 / OPS-DEPLOY-GATE-01: Minimalist 8-tool strictly read-only/plan/gate MCP server.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { createPythonEngineExecutor, type EngineExecutor } from "./engineBridge";
import { resolveSafeWorkspaceFile, resolveSafeWorkspaceRoot } from "./pathGuard";

export const OPS11X_MCP_TOOL_NAMES = [
  "inspect_infra_topology",
  "audit_infra_hardening",
  "evaluate_deploy_gate",
  "generate_release_runbook",
  "bootstrap_or_merge_ops",
  "analyze_plan_blast_radius",
  "verify_dr_backup_restore",
  "audit_live_drift",
] as const;

export const MAX_ALLOWED_MCP_TOOLS = 8;

type ToolResult = {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
};

function formatToolText(payload: string, isError: boolean): ToolResult {
  return {
    content: [{ type: "text", text: payload }],
    ...(isError ? { isError: true } : {}),
  };
}

function handleError(error: unknown): ToolResult {
  const message = error instanceof Error ? error.message : String(error);
  return formatToolText(JSON.stringify({ status: "ERROR", error: message }), true);
}

function registerInspectTopologyTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.tool(
    "inspect_infra_topology",
    "Read-only offline inspection of client-topology, roles, SOPS status, and frozen QA-11X contracts.",
    {
      workspace_path: z.string().min(1),
      topology_path: z.string().min(1).optional(),
    },
    async ({ workspace_path, topology_path }) => {
      try {
        const ws = resolveSafeWorkspaceRoot(workspace_path);
        const args = ["--workspace", ws];
        if (topology_path !== undefined) {
          args.push("--topology", resolveSafeWorkspaceFile(ws, topology_path));
        }
        const res = runEngine("engine.inspect_topology", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.exitCode !== 0,
        );
      } catch (error) {
        return handleError(error);
      }
    },
  );
}

function registerAuditHardeningTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.tool(
    "audit_infra_hardening",
    "Offline infrastructure hardening audit emitting SEC-06 redacted SARIF 2.1.0.",
    {
      workspace_path: z.string().min(1),
      external_sarif_paths: z.array(z.string().min(1)).optional(),
    },
    async ({ workspace_path, external_sarif_paths }) => {
      try {
        const ws = resolveSafeWorkspaceRoot(workspace_path);
        const args = ["--workspace", ws];
        for (const ext of external_sarif_paths ?? []) {
          args.push("--external-sarif", resolveSafeWorkspaceFile(ws, ext));
        }
        const res = runEngine("engine.audit_hardening", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.exitCode !== 0 && !res.stdout.trim(),
        );
      } catch (error) {
        return handleError(error);
      }
    },
  );
}

function registerEvaluateDeployGateTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.tool(
    "evaluate_deploy_gate",
    "Offline OPS-DEPLOY-GATE-01 check verifying topology, QA-11X attestation, fleet.lock, Restic backup, and N-1 rollback digest.",
    {
      workspace_path: z.string().min(1),
      topology_path: z.string().min(1),
      target_app: z.string().min(1),
      image_digest: z.string().min(1),
      rollback_digest: z.string().min(1).optional(),
      attestation_path: z.string().min(1).optional(),
      fleet_lock_path: z.string().min(1).optional(),
      backup_verified: z.boolean().optional(),
    },
    async (input) => {
      try {
        const ws = resolveSafeWorkspaceRoot(input.workspace_path);
        const topo = resolveSafeWorkspaceFile(ws, input.topology_path);
        const args = [
          "--topology",
          topo,
          "--target-app",
          input.target_app,
          "--image-digest",
          input.image_digest,
        ];
        if (input.rollback_digest !== undefined) {
          args.push("--rollback-digest", input.rollback_digest);
        }
        if (input.attestation_path !== undefined) {
          args.push(
            "--attestation",
            resolveSafeWorkspaceFile(ws, input.attestation_path),
          );
        }
        if (input.fleet_lock_path !== undefined) {
          args.push(
            "--fleet-lock",
            resolveSafeWorkspaceFile(ws, input.fleet_lock_path),
          );
        }
        if (input.backup_verified === false) {
          args.push("--backup-unverified");
        }
        const res = runEngine("engine.deploy_gate", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.exitCode !== 0 && !res.stdout.trim(),
        );
      } catch (error) {
        return handleError(error);
      }
    },
  );
}

function registerGenerateRunbookTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.tool(
    "generate_release_runbook",
    "Emits deterministic human-operator release and <15s N-1 rollback runbook for a GO verdict (zero live mutations).",
    {
      workspace_path: z.string().min(1),
      topology_path: z.string().min(1),
      verdict_path: z.string().min(1),
      format: z.enum(["json", "markdown"]).optional(),
    },
    async ({ workspace_path, topology_path, verdict_path, format }) => {
      try {
        const ws = resolveSafeWorkspaceRoot(workspace_path);
        const topo = resolveSafeWorkspaceFile(ws, topology_path);
        const verdict = resolveSafeWorkspaceFile(ws, verdict_path);
        const args = [
          "--topology",
          topo,
          "--verdict",
          verdict,
          "--format",
          format ?? "json",
        ];
        const res = runEngine("engine.runbook_gen", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.exitCode !== 0,
        );
      } catch (error) {
        return handleError(error);
      }
    },
  );
}

function registerBootstrapOpsTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.tool(
    "bootstrap_or_merge_ops",
    "Hydrates starter ops-11x configs inside a confined local workspace (dry_run: true default, zero production overwrites).",
    {
      workspace_path: z.string().min(1),
      client: z.string().min(2),
      provider: z.enum(["ssh_existing", "proxmox", "aws", "azure"]).optional(),
      profile: z.enum(["gitlab_registry", "zot", "zero_registry_zstd"]).optional(),
      dry_run: z.boolean().optional(),
      write_examples_on_conflict: z.boolean().optional(),
    },
    async (input) => {
      try {
        const ws = resolveSafeWorkspaceRoot(input.workspace_path);
        const args = [
          "--target",
          ws,
          "--client",
          input.client,
          "--provider",
          input.provider ?? "ssh_existing",
          "--profile",
          input.profile ?? "gitlab_registry",
        ];
        if (input.dry_run === false) {
          args.push("--apply");
        }
        if (input.write_examples_on_conflict === true) {
          args.push("--write-examples");
        }
        const res = runEngine("engine.bootstrap_ops", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.exitCode !== 0,
        );
      } catch (error) {
        return handleError(error);
      }
    },
  );
}

function registerAnalyzeBlastRadiusTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.tool(
    "analyze_plan_blast_radius",
    "Offline blast-radius classifier for OpenTofu plans, Ansible --check diffs, Compose configs, and Squawk PG17 migrations (blocks destructive DB/volume actions).",
    {
      workspace_path: z.string().min(1),
      plan_path: z.string().min(1),
      backup_override_verified: z.boolean().optional(),
    },
    async ({ workspace_path, plan_path, backup_override_verified }) => {
      try {
        const ws = resolveSafeWorkspaceRoot(workspace_path);
        const planFile = resolveSafeWorkspaceFile(ws, plan_path);
        const args = ["--plan", planFile];
        if (backup_override_verified === true) {
          args.push("--backup-override-verified");
        }
        const res = runEngine("engine.analyze_plan", args);
        const payload = res.stdout.trim() || res.stderr.trim();
        const isHardError = res.exitCode !== 0 && !res.stdout.trim();
        return formatToolText(payload, isHardError);
      } catch (error) {
        return handleError(error);
      }
    },
  );
}

function registerVerifyDrRestoreTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.tool(
    "verify_dr_backup_restore",
    "Offline verification of backup topology and host-orchestrated disposable PG17 DR restore reports (zero docker.sock).",
    {
      workspace_path: z.string().min(1),
      topology_path: z.string().min(1),
      report_path: z.string().min(1).optional(),
      max_age_hours: z.number().int().positive().optional(),
      max_rto_seconds: z.number().positive().optional(),
    },
    async (input) => {
      try {
        const ws = resolveSafeWorkspaceRoot(input.workspace_path);
        const topo = resolveSafeWorkspaceFile(ws, input.topology_path);
        const args = ["--topology", topo];
        if (input.report_path !== undefined) {
          args.push("--report", resolveSafeWorkspaceFile(ws, input.report_path));
        }
        if (input.max_age_hours !== undefined) {
          args.push("--max-age-hours", String(input.max_age_hours));
        }
        if (input.max_rto_seconds !== undefined) {
          args.push("--max-rto-seconds", String(input.max_rto_seconds));
        }
        const res = runEngine("engine.dr_restore", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.exitCode !== 0 && !res.stdout.trim(),
        );
      } catch (error) {
        return handleError(error);
      }
    },
  );
}

function registerAuditLiveDriftTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.tool(
    "audit_live_drift",
    "Compares declared topology vs observed state snapshot (offline default) or opt-in read-only HTTPS probe with OWASP anti-SSRF -> SARIF 2.1.0 (SEC-06).",
    {
      workspace_path: z.string().min(1),
      topology_path: z.string().min(1),
      observed_state_path: z.string().min(1).optional(),
      target_url: z.string().min(1).optional(),
      allow_live_ro: z.boolean().optional(),
      timeout_seconds: z.number().positive().max(5).optional(),
    },
    async (input) => {
      try {
        const ws = resolveSafeWorkspaceRoot(input.workspace_path);
        const topo = resolveSafeWorkspaceFile(ws, input.topology_path);
        const args = ["--topology", topo];
        if (input.observed_state_path !== undefined) {
          args.push(
            "--observed-state",
            resolveSafeWorkspaceFile(ws, input.observed_state_path),
          );
        }
        if (input.target_url !== undefined) {
          args.push("--target-url", input.target_url);
        }
        if (input.allow_live_ro === true) {
          args.push("--allow-live-ro");
        }
        if (input.timeout_seconds !== undefined) {
          args.push("--timeout", String(input.timeout_seconds));
        }
        const res = runEngine("engine.audit_drift", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.exitCode !== 0,
        );
      } catch (error) {
        return handleError(error);
      }
    },
  );
}

export function createOpsMcpServer(
  runEngine: EngineExecutor = createPythonEngineExecutor(),
): McpServer {
  const server = new McpServer({
    name: "@sinfallas/mcp-ops-11x",
    version: "1.0.0",
  });
  registerInspectTopologyTool(server, runEngine);
  registerAuditHardeningTool(server, runEngine);
  registerEvaluateDeployGateTool(server, runEngine);
  registerGenerateRunbookTool(server, runEngine);
  registerBootstrapOpsTool(server, runEngine);
  registerAnalyzeBlastRadiusTool(server, runEngine);
  registerVerifyDrRestoreTool(server, runEngine);
  registerAuditLiveDriftTool(server, runEngine);
  return server;
}
