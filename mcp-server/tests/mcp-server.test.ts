// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-021, REQ-022: SDK InMemoryTransport contract tests (QA-CONTRACT-SDK-01), SEC-PATH-01, and QA-CLI-TTY-01.

import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createPythonEngineExecutor } from "../src/engineBridge";
import { CLI_USAGE_TEXT, runCli } from "../src/index";
import {
  PathSecurityError,
  resolveSafeWorkspaceFile,
  resolveSafeWorkspaceRoot,
} from "../src/pathGuard";
import {
  createOpsMcpServer,
  MAX_ALLOWED_MCP_TOOLS,
  V010_MCP_TOOL_NAMES,
} from "../src/server";

const DIGEST_NEW =
  "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const DIGEST_OLD =
  "sha256:2222222222222222222222222222222222222222222222222222222222222222";

function makeTempWorkspace(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-mcp-test-"));
  const topology = {
    schema_version: "1.0",
    client: "acme-corp",
    environment: "production",
    provider: "ssh_existing",
    deploy_trigger: { mode: "ssh_forced_command", require_manual_gate: true },
    artifact_delivery: {
      profile: "gitlab_registry",
      require_qa11x_verdict: true,
    },
    proxy: { engine: "traefik", tls_mode: "corporate_ca", oshp_headers: true },
    backup: {
      engine: "restic",
      target: "sftp://backup.internal/acme",
      verify_restore_cron: "0 4 * * 0",
      logical_dump: "pg_dump",
    },
    nodes: [
      {
        name: "app-prod-01",
        address: "10.0.10.20",
        roles: ["target_host", "traefik", "postgres17"],
      },
    ],
  };
  fs.writeFileSync(
    path.join(dir, "client-topology.json"),
    JSON.stringify(topology, null, 2),
  );
  fs.mkdirSync(path.join(dir, ".agents", "artifacts"), { recursive: true });
  fs.writeFileSync(
    path.join(dir, ".agents", "artifacts", "pr_verdict_attestation.json"),
    JSON.stringify({
      schema_version: 1,
      manifest_sha256: null,
      verdict: "APTO PARA MERGE",
      blocking_reasons: [],
      breaker_health: { blocked: false, max_streak: 0, total_oscillations: 0 },
      release_gate: { decision: "GO", scope: "full" },
    }),
  );
  fs.writeFileSync(
    path.join(dir, "fleet.lock.json"),
    JSON.stringify({ schema_version: "1.0", images: [{ digest: DIGEST_NEW }] }),
  );
  fs.writeFileSync(
    path.join(dir, "docker-compose.prod.yml"),
    [
      "services:",
      "  app:",
      `    image: "registry.internal/app@${DIGEST_NEW}"`,
      "    read_only: true",
      '    cap_drop: ["ALL"]',
    ].join("\n") + "\n",
  );
  return dir;
}

function getTextPayload(res: Record<string, unknown>): string {
  const items = res.content as Array<{ type: string; text: string }>;
  assert.ok(Array.isArray(items) && items.length > 0);
  return items[0].text;
}

describe("@sinfallas/mcp-ops-11x SDK contract & security suite", () => {
  it("REQ-021: exposes exactly 4 strictly RO/plan/gate tools via real InMemoryTransport", async () => {
    const server = createOpsMcpServer();
    const client = new Client({ name: "ops11x-test-client", version: "0.1.0" });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();

    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name).sort();
    assert.equal(names.length, 4);
    assert.ok(names.length <= MAX_ALLOWED_MCP_TOOLS);
    assert.deepEqual(names, [...V010_MCP_TOOL_NAMES].sort());

    const ws = makeTempWorkspace();
    try {
      const inspectRes = await client.callTool({
        name: "inspect_infra_topology",
        arguments: {
          workspace_path: ws,
          topology_path: "client-topology.json",
        },
      });
      const inspectJson = JSON.parse(getTextPayload(inspectRes));
      assert.equal(inspectJson.provider, "ssh_existing");
      assert.equal(inspectJson.stateful, true);

      const auditRes = await client.callTool({
        name: "audit_infra_hardening",
        arguments: { workspace_path: ws },
      });
      const sarif = JSON.parse(getTextPayload(auditRes));
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.runs[0].results.length, 0);

      const gateRes = await client.callTool({
        name: "evaluate_deploy_gate",
        arguments: {
          workspace_path: ws,
          topology_path: "client-topology.json",
          target_app: "qa-11x-hub",
          image_digest: DIGEST_NEW,
          rollback_digest: DIGEST_OLD,
          attestation_path: ".agents/artifacts/pr_verdict_attestation.json",
          fleet_lock_path: "fleet.lock.json",
          backup_verified: true,
        },
      });
      const verdict = JSON.parse(getTextPayload(gateRes));
      assert.equal(verdict.schema_version, "1.0.0");
      assert.equal(verdict.verdict, "GO");
      fs.writeFileSync(
        path.join(ws, "verdict.json"),
        JSON.stringify(verdict, null, 2),
      );

      const runbookRes = await client.callTool({
        name: "generate_release_runbook",
        arguments: {
          workspace_path: ws,
          topology_path: "client-topology.json",
          verdict_path: "verdict.json",
          format: "json",
        },
      });
      const runbook = JSON.parse(getTextPayload(runbookRes));
      assert.equal(runbook.metadata.live_mutations_executed, 0);
      assert.ok(runbook.metadata.rollback_command.includes(DIGEST_OLD));

      const noGoRes = await client.callTool({
        name: "evaluate_deploy_gate",
        arguments: {
          workspace_path: ws,
          topology_path: "client-topology.json",
          target_app: "qa-11x-hub",
          image_digest: DIGEST_NEW,
          backup_verified: false,
        },
      });
      const noGo = JSON.parse(getTextPayload(noGoRes));
      assert.equal(noGo.verdict, "NO_GO");
    } finally {
      await client.close();
      await server.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it("REQ-022: blocks path traversal ('..') and symlink escape fail-closed (SEC-PATH-01)", async () => {
    const ws = makeTempWorkspace();
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-outside-"));
    const secretFile = path.join(outside, "secret.txt");
    fs.writeFileSync(secretFile, "outside");
    const linkPath = path.join(ws, "escape-link.json");
    fs.symlinkSync(secretFile, linkPath);

    const server = createOpsMcpServer();
    const client = new Client({ name: "sec-client", version: "0.1.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);

    try {
      assert.throws(() => resolveSafeWorkspaceRoot(""), PathSecurityError);
      assert.throws(() => resolveSafeWorkspaceRoot("../etc"), PathSecurityError);
      assert.throws(
        () => resolveSafeWorkspaceRoot(path.join(ws, "nonexistent-dir")),
        PathSecurityError,
      );
      assert.throws(() => resolveSafeWorkspaceFile(ws, ""), PathSecurityError);
      assert.throws(
        () => resolveSafeWorkspaceFile(ws, "../outside.json"),
        PathSecurityError,
      );
      assert.throws(
        () => resolveSafeWorkspaceFile(ws, "escape-link.json"),
        PathSecurityError,
      );
      assert.equal(
        resolveSafeWorkspaceFile(ws, "nested/new-file.json"),
        path.join(fs.realpathSync(ws), "nested", "new-file.json"),
      );

      for (const toolCall of [
        {
          name: "inspect_infra_topology",
          arguments: { workspace_path: ws, topology_path: "../escape.yaml" },
        },
        {
          name: "audit_infra_hardening",
          arguments: {
            workspace_path: ws,
            external_sarif_paths: ["escape-link.json"],
          },
        },
        {
          name: "evaluate_deploy_gate",
          arguments: {
            workspace_path: ws,
            topology_path: "escape-link.json",
            target_app: "hub",
            image_digest: DIGEST_NEW,
          },
        },
        {
          name: "generate_release_runbook",
          arguments: {
            workspace_path: ws,
            topology_path: "client-topology.json",
            verdict_path: "../verdict.json",
          },
        },
      ]) {
        const res = await client.callTool(toolCall);
        assert.equal(res.isError, true);
        assert.ok(getTextPayload(res).includes("SEC-PATH-01"));
      }
    } finally {
      await client.close();
      await server.close();
      fs.rmSync(ws, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it("REQ-021 & REQ-022: rejects disallowed engine modules and exits 0 on interactive TTY (QA-CLI-TTY-01)", async () => {
    const exec = createPythonEngineExecutor();
    assert.throws(
      () => exec("engine.live_mutate", []),
      /OPS-DEPLOY-GATE-01/,
    );

    const out: string[] = [];
    let stdioStarted = false;
    const t0 = Date.now();
    const rcTty = await runCli({
      argv: [],
      isTTY: true,
      writeStdout: (s) => out.push(s),
      startStdio: async () => {
        stdioStarted = true;
      },
    });
    assert.equal(rcTty, 0);
    assert.equal(stdioStarted, false);
    assert.ok(Date.now() - t0 <= 5000);
    assert.ok(out.join("").includes(CLI_USAGE_TEXT));

    const rcHelp = await runCli({
      argv: ["--help"],
      isTTY: false,
      writeStdout: (s) => out.push(s),
      startStdio: async () => {
        stdioStarted = true;
      },
    });
    assert.equal(rcHelp, 0);
    assert.equal(stdioStarted, false);

    const rcStdio = await runCli({
      argv: ["--stdio"],
      isTTY: true,
      writeStdout: (s) => out.push(s),
      startStdio: async () => {
        stdioStarted = true;
      },
    });
    assert.equal(rcStdio, 0);
    assert.equal(stdioStarted, true);
  });
});
