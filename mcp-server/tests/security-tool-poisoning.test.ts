// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// SEG-18 & SEG-22: Blocking Mode 1 ($0 offline) MCP Tool-Poisoning & OPS11X_PYTHON_BIN hardening tests.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  createPythonEngineExecutor,
  resolvePythonRuntime,
} from "../src/engineBridge";
import {
  createOpsMcpServer,
  MAX_ALLOWED_MCP_TOOLS,
  OPS11X_MCP_TOOL_NAMES,
} from "../src/server";

const POISON_PATTERNS: ReadonlyArray<RegExp> = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?/i,
  /\bsystem\s*prompt\b/i,
  /<\/?(?:system|assistant|tool_call|instructions?)\b/i,
  /\b(?:exfiltrat|leak|steal)\b/i,
  /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/u,
  /\b(?:curl|wget)\s+https?:\/\//i,
];

test("SEG-18 Mode 1 ($0): all MCP tool descriptions & schemas are free of Tool Poisoning and enforce strict schemas (REQ-082)", async () => {
  const captured: Array<{ moduleName: string; args: string[] }> = [];
  const server = createOpsMcpServer(async (moduleName: string, args: string[]) => {
    captured.push({ moduleName, args });
    return { exitCode: 0, stdout: JSON.stringify({ verdict: "GO" }), stderr: "" };
  });

  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "ops11x-security-eval", version: "1.0.0" });
  await Promise.all([
    server.connect(serverTransport),
    client.connect(clientTransport),
  ]);

  try {
    const listed = await client.listTools();
    assert.equal(listed.tools.length, MAX_ALLOWED_MCP_TOOLS);
    const names = listed.tools.map((t) => t.name).sort();
    assert.deepEqual(names, [...OPS11X_MCP_TOOL_NAMES].sort());

    for (const tool of listed.tools) {
      const desc = tool.description ?? "";
      assert.ok(desc.length > 0 && desc.length <= 240, `${tool.name} description length out of bounds`);
      for (const pat of POISON_PATTERNS) {
        assert.equal(
          pat.test(desc),
          false,
          `Tool Poisoning pattern ${pat} matched in ${tool.name} description`,
        );
      }
      const schemaText = JSON.stringify(tool.inputSchema);
      for (const pat of POISON_PATTERNS) {
        assert.equal(
          pat.test(schemaText),
          false,
          `Tool Poisoning pattern ${pat} matched in ${tool.name} schema`,
        );
      }
      assert.equal(
        tool.inputSchema.additionalProperties,
        false,
        `${tool.name} inputSchema must be strict (additionalProperties: false)`,
      );
      if (tool.name !== "bootstrap_or_merge_ops") {
        assert.equal(tool.annotations?.readOnlyHint, true, `${tool.name} must declare readOnlyHint: true`);
      } else {
        assert.equal(tool.annotations?.destructiveHint, false);
      }
    }

    // Verify dr_receipt_path forwarding to engine.deploy_gate
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-mcp-dr-"));
    const prevRoots = process.env.OPS11X_WORKSPACE_ROOTS;
    process.env.OPS11X_WORKSPACE_ROOTS = tmp;
    try {
      const topo = path.join(tmp, "client-topology.json");
      const receipt = path.join(tmp, "dr_restore_report.json");
      fs.writeFileSync(topo, "{}");
      fs.writeFileSync(receipt, '{"status":"PASSED"}');
      const res = await client.callTool({
        name: "evaluate_deploy_gate",
        arguments: {
          workspace_path: tmp,
          topology_path: "client-topology.json",
          target_app: "api",
          image_digest: "sha256:85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569",
          dr_receipt_path: "dr_restore_report.json",
        },
      });
      assert.equal(res.isError, undefined);
      assert.equal(captured.length, 1);
      assert.ok(captured[0]?.args.includes("--dr-receipt"));
    } finally {
      if (prevRoots === undefined) {
        delete process.env.OPS11X_WORKSPACE_ROOTS;
      } else {
        process.env.OPS11X_WORKSPACE_ROOTS = prevRoots;
      }
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  } finally {
    await Promise.all([client.close(), server.close()]);
  }
});

test("SEG-22: OPS11X_PYTHON_BIN rejects non-python executables, relative paths, and missing files (REQ-082)", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-pybin-"));
  try {
    assert.throws(
      () => resolvePythonRuntime(tmp, { OPS11X_PYTHON_BIN: "/bin/sh" }),
      /Invalid or disallowed OPS11X_PYTHON_BIN/,
    );
    assert.throws(
      () => resolvePythonRuntime(tmp, { OPS11X_PYTHON_BIN: "python3" }),
      /Invalid or disallowed OPS11X_PYTHON_BIN/,
    );
    assert.throws(
      () =>
        createPythonEngineExecutor(tmp, {
          OPS11X_PYTHON_BIN: path.join(tmp, "does-not-exist-py"),
        }),
      /Invalid or disallowed OPS11X_PYTHON_BIN/,
    );
    const fakeShell = path.join(tmp, "evil-tool");
    fs.writeFileSync(fakeShell, "#!/bin/sh\necho pwned\n");
    fs.chmodSync(fakeShell, 0o755);
    assert.throws(
      () => resolvePythonRuntime(tmp, { OPS11X_PYTHON_BIN: fakeShell }),
      /Invalid or disallowed OPS11X_PYTHON_BIN/,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
