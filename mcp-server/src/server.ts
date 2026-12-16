// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-021, REQ-022 / OPS-DEPLOY-GATE-01: Minimalist 4-tool strictly read-only/plan/gate MCP server.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import { createPythonEngineExecutor, type EngineExecutor } from "./engineBridge";
import { resolveSafeWorkspaceFile, resolveSafeWorkspaceRoot } from "./pathGuard";

export const V010_MCP_TOOL_NAMES = [
  "inspect_infra_topology",
  "audit_infra_hardening",
  "evaluate_deploy_gate",
  "generate_release_runbook",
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

export function createOpsMcpServer(
  runEngine: EngineExecutor = createPythonEngineExecutor(),
): McpServer {
  const server = new McpServer({
    name: "@sinfallas/mcp-ops-11x",
    version: "0.1.0",
  });
  registerInspectTopologyTool(server, runEngine);
  registerAuditHardeningTool(server, runEngine);
  registerEvaluateDeployGateTool(server, runEngine);
  registerGenerateRunbookTool(server, runEngine);
  return server;
}
