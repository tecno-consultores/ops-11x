#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-022 / QA-CLI-TTY-01: Dual CLI/MCP entrypoint exiting immediately on interactive TTY without --stdio.

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createOpsMcpServer, OPS11X_MCP_TOOL_NAMES } from "./server";

export const CLI_USAGE_TEXT = [
  "@sinfallas/mcp-ops-11x v0.3.0 — Sovereign Infrastructure Read-Only MCP Server (OPS-DEPLOY-GATE-01)",
  "",
  "Usage:",
  "  mcp-ops-11x --stdio    Start MCP server over stdio transport (strictly read-only/plan/gate)",
  "  mcp-ops-11x --help     Show this usage message and exit 0",
  "",
  `Exposed tools (${OPS11X_MCP_TOOL_NAMES.length}/8): ${OPS11X_MCP_TOOL_NAMES.join(", ")}`,
].join("\n");

export interface CliRuntime {
  argv: string[];
  isTTY: boolean;
  writeStdout: (text: string) => void;
  startStdio: () => Promise<void>;
}

export async function runCli(runtime: CliRuntime): Promise<number> {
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
