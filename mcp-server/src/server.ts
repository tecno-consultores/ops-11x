// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-022, REQ-038, REQ-039, REQ-102, REQ-110 / OPS-DEPLOY-GATE-01: Minimalist 9-tool MCP server (8 RO/plan/gate/verify + 1 opt-in local scaffold).

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import {
  createPythonEngineExecutor,
  type EngineExecResult,
  type EngineExecutor,
} from "./engineBridge";
import { resolveSafeWorkspaceFile, resolveSafeWorkspaceRoot } from "./pathGuard";
import { PACKAGE_VERSION } from "./updateCheck";

export const OPS11X_MCP_TOOL_NAMES = [
  "inspect_infra_topology",
  "audit_infra_hardening",
  "evaluate_deploy_gate",
  "generate_release_runbook",
  "bootstrap_or_merge_ops",
  "analyze_plan_blast_radius",
  "verify_dr_backup_restore",
  "audit_live_drift",
  "verify_live_deployment",
] as const;

export const MAX_ALLOWED_MCP_TOOLS = 9;

const RO_TOOL_ANNOTATIONS: ToolAnnotations = Object.freeze({
  readOnlyHint: true,
  openWorldHint: false,
});

const LIVE_RO_TOOL_ANNOTATIONS: ToolAnnotations = Object.freeze({
  readOnlyHint: true,
  openWorldHint: true,
});

const LOCAL_SCAFFOLD_ANNOTATIONS: ToolAnnotations = Object.freeze({
  readOnlyHint: false,
  idempotentHint: true,
  destructiveHint: false,
  openWorldHint: false,
});

type ToolResult = {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean;
};

const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g;

function compactPayload(raw: string): string {
  const clean = raw.replace(ANSI_RE, "").trim();
  try {
    return JSON.stringify(JSON.parse(clean));
  } catch {
    return clean;
  }
}

function formatToolText(payload: string, isError: boolean): ToolResult {
  return {
    content: [{ type: "text", text: compactPayload(payload) }],
    ...(isError ? { isError: true } : {}),
  };
}

function formatVerdictResult(res: EngineExecResult): ToolResult {
  if (res.crashed === true) {
    return formatToolText(
      res.stderr.trim() || res.stdout.trim() || "Engine subprocess crashed or timed out",
      true,
    );
  }
  const hasStdout = Boolean(res.stdout.trim());
  const isError = res.exitCode === 2 || (res.exitCode !== 0 && !hasStdout);
  return formatToolText(res.stdout.trim() || res.stderr.trim(), isError);
}

function handleError(error: unknown): ToolResult {
  const message = error instanceof Error ? error.message : String(error);
  return formatToolText(JSON.stringify({ status: "ERROR", error: message }), true);
}

function registerInspectTopologyTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.registerTool(
    "inspect_infra_topology",
    {
      description: "RO topology, SOPS & contract inspect.",
      inputSchema: z
        .object({
          workspace_path: z.string().min(1),
          topology_path: z.string().min(1).optional(),
        })
        .strict(),
      annotations: RO_TOOL_ANNOTATIONS,
    },
    async ({ workspace_path, topology_path }) => {
      try {
        const ws = resolveSafeWorkspaceRoot(workspace_path);
        const args = ["--workspace", ws];
        if (topology_path !== undefined) {
          args.push("--topology", resolveSafeWorkspaceFile(ws, topology_path));
        }
        const res = await runEngine("engine.inspect_topology", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.crashed === true || res.exitCode !== 0,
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
  server.registerTool(
    "audit_infra_hardening",
    {
      description: "Offline hardening audit (SARIF).",
      inputSchema: z
        .object({
          workspace_path: z.string().min(1),
          external_sarif_paths: z.array(z.string().min(1)).optional(),
          detail: z.enum(["summary", "full"]).optional(),
          limit: z.number().int().min(1).max(50).optional(),
          offset: z.number().int().min(0).optional(),
        })
        .strict(),
      annotations: RO_TOOL_ANNOTATIONS,
    },
    async ({ workspace_path, external_sarif_paths, detail, limit, offset }) => {
      try {
        const ws = resolveSafeWorkspaceRoot(workspace_path);
        const args = ["--workspace", ws];
        for (const ext of external_sarif_paths ?? []) {
          args.push("--external-sarif", resolveSafeWorkspaceFile(ws, ext));
        }
        if (detail !== "full") {
          args.push("--summary");
          if (limit !== undefined) {
            args.push("--limit", String(limit));
          }
          if (offset !== undefined) {
            args.push("--offset", String(offset));
          }
        }
        const res = await runEngine("engine.audit_hardening", args);
        return formatVerdictResult(res);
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
  server.registerTool(
    "evaluate_deploy_gate",
    {
      description: "Deploy gate (verdict/lock/DR/N-1).",
      inputSchema: z
        .object({
          workspace_path: z.string().min(1),
          topology_path: z.string().min(1),
          target_app: z.string().min(1),
          image_digest: z.string().min(1),
          rollback_digest: z.string().min(1).optional(),
          attestation_path: z.string().min(1).optional(),
          fleet_lock_path: z.string().min(1).optional(),
          dr_receipt_path: z.string().min(1).optional(),
          backup_verified: z.boolean().optional(),
        })
        .strict(),
      annotations: RO_TOOL_ANNOTATIONS,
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
        if (input.dr_receipt_path !== undefined) {
          args.push(
            "--dr-receipt",
            resolveSafeWorkspaceFile(ws, input.dr_receipt_path),
          );
        }
        if (input.backup_verified === true) {
          args.push("--backup-verified");
        }
        const res = await runEngine("engine.deploy_gate", args);
        return formatVerdictResult(res);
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
  server.registerTool(
    "generate_release_runbook",
    {
      description: "Release & <15s rollback runbook.",
      inputSchema: z
        .object({
          workspace_path: z.string().min(1),
          topology_path: z.string().min(1),
          verdict_path: z.string().min(1),
          format: z.enum(["json", "markdown"]).optional(),
        })
        .strict(),
      annotations: RO_TOOL_ANNOTATIONS,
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
        const res = await runEngine("engine.runbook_gen", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.crashed === true || res.exitCode !== 0,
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
  server.registerTool(
    "bootstrap_or_merge_ops",
    {
      description: "Local ops-11x scaffold (dry_run).",
      inputSchema: z
        .object({
          workspace_path: z.string().min(1),
          client: z.string().min(2),
          provider: z
            .enum(["ssh_existing", "proxmox", "aws", "azure"])
            .optional(),
          profile: z
            .enum(["gitlab_registry", "ghcr", "zot", "zero_registry_zstd"])
            .optional(),
          forge: z.enum(["gitlab_ci", "github_actions"]).optional(),
          ci_mode: z.enum(["standalone", "include"]).optional(),
          dry_run: z.boolean().optional(),
          confirm_local_write: z.boolean().optional(),
          write_examples_on_conflict: z.boolean().optional(),
        })
        .strict(),
      annotations: LOCAL_SCAFFOLD_ANNOTATIONS,
    },
    async (input) => {
      try {
        if (input.dry_run === false && input.confirm_local_write !== true) {
          return formatToolText(
            JSON.stringify({
              status: "ERROR",
              diagnostic_code: "OPS-DEPLOY-GATE-01",
              error:
                "OPS-DEPLOY-GATE-01: local scaffold write requires confirm_local_write=true when dry_run=false.",
            }),
            true,
          );
        }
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
          "--forge",
          input.forge ?? "gitlab_ci",
          "--ci-mode",
          input.ci_mode ?? "standalone",
        ];
        if (input.dry_run === false) {
          args.push("--apply");
        }
        if (input.write_examples_on_conflict === true) {
          args.push("--write-examples");
        }
        const res = await runEngine("engine.bootstrap_ops", args);
        return formatToolText(
          res.stdout.trim() || res.stderr.trim(),
          res.crashed === true || res.exitCode !== 0,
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
  server.registerTool(
    "analyze_plan_blast_radius",
    {
      description: "Plan blast-radius (Tofu/Compose/SQL).",
      inputSchema: z
        .object({
          workspace_path: z.string().min(1),
          plan_path: z.string().min(1),
          backup_override_verified: z.boolean().optional(),
        })
        .strict(),
      annotations: RO_TOOL_ANNOTATIONS,
    },
    async ({ workspace_path, plan_path, backup_override_verified }) => {
      try {
        const ws = resolveSafeWorkspaceRoot(workspace_path);
        const planFile = resolveSafeWorkspaceFile(ws, plan_path);
        const args = ["--plan", planFile];
        if (backup_override_verified === true) {
          args.push("--backup-override-verified");
        }
        const res = await runEngine("engine.analyze_plan", args);
        return formatVerdictResult(res);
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
  server.registerTool(
    "verify_dr_backup_restore",
    {
      description: "PG17 DR restore verify (0 socket).",
      inputSchema: z
        .object({
          workspace_path: z.string().min(1),
          topology_path: z.string().min(1),
          report_path: z.string().min(1).optional(),
          max_age_hours: z.number().int().positive().optional(),
          max_rto_seconds: z.number().positive().optional(),
        })
        .strict(),
      annotations: RO_TOOL_ANNOTATIONS,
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
        const res = await runEngine("engine.dr_restore", args);
        return formatVerdictResult(res);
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
  server.registerTool(
    "audit_live_drift",
    {
      description: "Observed state or RO HTTPS drift.",
      inputSchema: z
        .object({
          workspace_path: z.string().min(1),
          topology_path: z.string().min(1),
          observed_state_path: z.string().min(1).optional(),
          target_url: z.string().min(1).optional(),
          allow_live_ro: z.boolean().optional(),
          timeout_seconds: z.number().positive().max(5).optional(),
          detail: z.enum(["summary", "full"]).optional(),
          limit: z.number().int().min(1).max(50).optional(),
          offset: z.number().int().min(0).optional(),
        })
        .strict(),
      annotations: LIVE_RO_TOOL_ANNOTATIONS,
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
        if (input.detail !== "full") {
          args.push("--summary");
          if (input.limit !== undefined) {
            args.push("--limit", String(input.limit));
          }
          if (input.offset !== undefined) {
            args.push("--offset", String(input.offset));
          }
        }
        const res = await runEngine("engine.audit_drift", args);
        return formatVerdictResult(res);
      } catch (error) {
        return handleError(error);
      }
    },
  );
}

function registerVerifyLiveDeploymentTool(
  server: McpServer,
  runEngine: EngineExecutor,
): void {
  server.registerTool(
    "verify_live_deployment",
    {
      description: "RO post-deploy health/TLS/ports/backup.",
      inputSchema: z
        .object({
          workspace_path: z.string().min(1),
          topology_path: z.string().min(1),
          app: z.string().min(1),
          expected_digest: z.string().min(1),
          health_url: z.string().min(1).optional(),
          observed_file_path: z.string().min(1).optional(),
          backup_evidence_path: z.string().min(1).optional(),
          allow_live_ro: z.boolean().optional(),
          timeout_seconds: z.number().positive().max(5).optional(),
        })
        .strict(),
      annotations: LIVE_RO_TOOL_ANNOTATIONS,
    },
    async (input) => {
      try {
        const ws = resolveSafeWorkspaceRoot(input.workspace_path);
        const topo = resolveSafeWorkspaceFile(ws, input.topology_path);
        const args = [
          "--topology",
          topo,
          "--app",
          input.app,
          "--expected-digest",
          input.expected_digest,
        ];
        if (input.health_url !== undefined) {
          args.push("--health-url", input.health_url);
        }
        if (input.observed_file_path !== undefined) {
          args.push(
            "--observed-file",
            resolveSafeWorkspaceFile(ws, input.observed_file_path),
          );
        }
        if (input.backup_evidence_path !== undefined) {
          args.push(
            "--backup-evidence",
            resolveSafeWorkspaceFile(ws, input.backup_evidence_path),
          );
        }
        if (input.allow_live_ro === true) {
          args.push("--allow-live-ro");
        }
        if (input.timeout_seconds !== undefined) {
          args.push("--timeout", String(input.timeout_seconds));
        }
        const res = await runEngine("engine.verify_deploy", args);
        return formatVerdictResult(res);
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
    version: PACKAGE_VERSION,
  });
  registerInspectTopologyTool(server, runEngine);
  registerAuditHardeningTool(server, runEngine);
  registerEvaluateDeployGateTool(server, runEngine);
  registerGenerateRunbookTool(server, runEngine);
  registerBootstrapOpsTool(server, runEngine);
  registerAnalyzeBlastRadiusTool(server, runEngine);
  registerVerifyDrRestoreTool(server, runEngine);
  registerAuditLiveDriftTool(server, runEngine);
  registerVerifyLiveDeploymentTool(server, runEngine);
  return server;
}
