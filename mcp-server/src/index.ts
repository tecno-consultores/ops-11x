#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-022 / QA-CLI-TTY-01: Dual CLI/MCP entrypoint exiting immediately on interactive TTY without --stdio.

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { runDoctorCli } from "./doctor";
import { createOpsMcpServer, OPS11X_MCP_TOOL_NAMES } from "./server";
import type { DnsLookupAllFn } from "./updateCheck";
import { runUpgradeCli } from "./upgrade";

export const CLI_USAGE_TEXT = [
  "@sinfallas/mcp-ops-11x v2.0.0 — Sovereign Infrastructure Read-Only MCP Server (OPS-DEPLOY-GATE-01)",
  "",
  "Usage:",
  "  mcp-ops-11x --stdio                             Start MCP server over stdio transport (8 RO/plan/gate/verify + 1 opt-in scaffold)",
  "  mcp-ops-11x --json                              Emit deterministic JSON server/tool catalog and exit 0",
  "  mcp-ops-11x doctor [--live] [--offline] [--json]  Check Python engine, _npx caches & npm/PyPI updates",
  "  mcp-ops-11x upgrade [--cache-only] [--offline] [--dry-run] [--json]  Prune stale _npx caches & print safe upgrade commands",
  "  mcp-ops-11x --help                              Show this usage message and exit 0",
  "",
  "Exit codes (QA-CLI-DUAL-UX-01):",
  "  0  PASS (help/json printed or stdio server exited cleanly)",
  "  2  CLI usage error (OPS-CLI-001; run with --help)",
  "",
  `Exposed tools (${OPS11X_MCP_TOOL_NAMES.length}/9): ${OPS11X_MCP_TOOL_NAMES.join(", ")}`,
].join("\n");

const ALLOWED_FLAGS = new Set(["--help", "-h", "--stdio", "--json"]);

export interface CliRuntime {
  argv: string[];
  isTTY: boolean;
  env?: Readonly<Record<string, string | undefined>>;
  homeDir?: string;
  npmCurrentVersion?: string;
  pypiCurrentVersion?: string;
  npmFetchFn?: typeof fetch;
  npmDnsLookupFn?: DnsLookupAllFn;
  pypiFetchFn?: typeof fetch;
  pypiDnsLookupFn?: DnsLookupAllFn;
  resolvePythonFn?: () => { pythonBin: string; useRepoPythonPath: boolean };
  writeStdout: (text: string) => void;
  writeStderr?: (text: string) => void;
  startStdio: () => Promise<void>;
}

export async function runCli(runtime: CliRuntime): Promise<number> {
  const writeErr = runtime.writeStderr ?? runtime.writeStdout;
  const subcommand = runtime.argv[0];
  if (subcommand === "doctor") {
    return runDoctorCli({
      argv: runtime.argv.slice(1),
      env: runtime.env,
      homeDir: runtime.homeDir,
      npmCurrentVersion: runtime.npmCurrentVersion,
      pypiCurrentVersion: runtime.pypiCurrentVersion,
      npmFetchFn: runtime.npmFetchFn,
      npmDnsLookupFn: runtime.npmDnsLookupFn,
      pypiFetchFn: runtime.pypiFetchFn,
      pypiDnsLookupFn: runtime.pypiDnsLookupFn,
      resolvePythonFn: runtime.resolvePythonFn,
      writeStdout: runtime.writeStdout,
      writeStderr: writeErr,
    });
  }
  if (subcommand === "upgrade") {
    return runUpgradeCli({
      argv: runtime.argv.slice(1),
      env: runtime.env,
      homeDir: runtime.homeDir,
      npmCurrentVersion: runtime.npmCurrentVersion,
      pypiCurrentVersion: runtime.pypiCurrentVersion,
      npmFetchFn: runtime.npmFetchFn,
      npmDnsLookupFn: runtime.npmDnsLookupFn,
      pypiFetchFn: runtime.pypiFetchFn,
      pypiDnsLookupFn: runtime.pypiDnsLookupFn,
      writeStdout: runtime.writeStdout,
      writeStderr: writeErr,
    });
  }
  const unknown = runtime.argv.find((arg) => !ALLOWED_FLAGS.has(arg));
  if (unknown !== undefined) {
    writeErr(
      `${JSON.stringify({
        schema_version: "1.0.0",
        command: "mcp-ops-11x",
        status: "ERROR",
        exit_code: 2,
        diagnostic_code: "OPS-CLI-001",
        error: `Unknown flag: ${unknown}`,
        remediation: "Run `mcp-ops-11x --help` for valid flags.",
      })}\n`,
    );
    return 2;
  }
  if (runtime.argv.includes("--json")) {
    runtime.writeStdout(
      `${JSON.stringify({
        schema_version: "1.0.0",
        command: "mcp-ops-11x",
        status: "PASS",
        exit_code: 0,
        diagnostic_code: "OPS-MCP-000",
        version: "2.0.0",
        tools_count: OPS11X_MCP_TOOL_NAMES.length,
        tools_ceiling: 9,
        tools: [...OPS11X_MCP_TOOL_NAMES],
      })}\n`,
    );
    return 0;
  }
  const wantsHelp =
    runtime.argv.includes("--help") || runtime.argv.includes("-h");
  const wantsStdio = runtime.argv.includes("--stdio");
  if (wantsHelp || (runtime.isTTY && !wantsStdio)) {
    runtime.writeStdout(`${CLI_USAGE_TEXT}\n`);
    return 0;
  }
  await runtime.startStdio();
  return 0;
}

/* node:coverage disable */
if (require.main === module) {
  void runCli({
    argv: process.argv.slice(2),
    isTTY: Boolean(process.stdin.isTTY),
    writeStdout: (text: string) => process.stdout.write(text),
    writeStderr: (text: string) => process.stderr.write(text),
    startStdio: async () => {
      const server = createOpsMcpServer();
      const transport = new StdioServerTransport();
      await server.connect(transport);
    },
  }).then((code) => {
    if (code !== 0) {
      process.exitCode = code;
    }
  });
}
/* node:coverage enable */
