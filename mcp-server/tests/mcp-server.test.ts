// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-022, REQ-038, REQ-039: SDK InMemoryTransport contract tests (QA-CONTRACT-SDK-01), SEC-PATH-01, and QA-CLI-TTY-01.

import assert from "node:assert/strict";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import {
  createPythonEngineExecutor,
  findExecutableInPath,
  parsePythonShebang,
  resolvePythonRuntime,
} from "../src/engineBridge";
import { CLI_USAGE_TEXT, runCli } from "../src/index";
import {
  getAllowedWorkspaceRoots,
  PathSecurityError,
  resolveSafeWorkspaceFile,
  resolveSafeWorkspaceRoot,
} from "../src/pathGuard";
import {
  createOpsMcpServer,
  MAX_ALLOWED_MCP_TOOLS,
  OPS11X_MCP_TOOL_NAMES,
} from "../src/server";

const DIGEST_NEW =
  "sha256:85751f9af446c134c026868b32e38a75e1819ed0c7e51f35d3bef46cac344569";
const DIGEST_OLD =
  "sha256:0bec5531d169bbc5b78b3aee763870c6faef0faf4723aef985a1bfeeb9eac2fa";
const TEST_HMAC_KEY = "FAKE_TEST_ONLY_MCP_OPS11X_HMAC_KEY";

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
  const attCore = {
    ast_dependents: [],
    blocking_reasons: [],
    breaker_health: { blocked: false, max_streak: 0, total_oscillations: 0 },
    changed_files: ["src/app.py"],
    diff_coverage: {
      branch_coverage_pct: 95.8,
      line_coverage_pct: 97.5,
      status: "PASSED",
    },
    generated_at_utc: "2026-12-15T20:00:00Z",
    git_head_sha: "f0f0d45",
    git_tree_sha: "a".repeat(40),
    manifest_sha256: null,
    qa_evidence_stages: ["lint", "unit"],
    release_gate: { decision: "GO", scope: "full" },
    risk_level: "BAJO",
    schema_version: 1,
    verdict: "APTO PARA MERGE",
    worktree_clean: true,
  };
  const attSha = crypto
    .createHash("sha256")
    .update(JSON.stringify(attCore))
    .digest("hex");
  const attHmac = crypto
    .createHmac("sha256", TEST_HMAC_KEY)
    .update(JSON.stringify(attCore))
    .digest("hex");
  fs.writeFileSync(
    path.join(dir, ".agents", "artifacts", "pr_verdict_attestation.json"),
    JSON.stringify({
      ...attCore,
      attestation_sha256: attSha,
      hmac_sha256: attHmac,
    }),
  );
  const fleetRaw = JSON.stringify({
    schema_version: "1.0",
    manifest_sha256: `sha256:${"4".repeat(64)}`,
    certified_at: "2026-12-15T20:00:00Z",
    images: [
      {
        id: "qa-11x-hub",
        group: "qa-11x",
        repo: "registry.internal/app",
        tag: "1.0.0",
        digest: DIGEST_NEW,
        platforms: ["linux/amd64", "linux/arm64"],
        certified: true,
      },
    ],
  });
  fs.writeFileSync(path.join(dir, "fleet.lock.json"), fleetRaw);
  const fleetMac = crypto
    .createHmac("sha256", TEST_HMAC_KEY)
    .update(fleetRaw)
    .digest("hex");
  fs.writeFileSync(
    path.join(dir, "fleet.lock.json.hmac"),
    `hmac-sha256:${fleetMac}  fleet.lock.json\n`,
  );
  fs.writeFileSync(
    path.join(dir, "dr_restore_report.json"),
    JSON.stringify({
      status: "PASSED",
      backup_sha256: crypto
        .createHash("sha256")
        .update("mcp-test-backup")
        .digest("hex"),
      verified_at_utc: new Date().toISOString(),
    }),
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

async function withWorkspaceRoots<T>(
  roots: string | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  const previous = process.env.OPS11X_WORKSPACE_ROOTS;
  if (roots === undefined) {
    delete process.env.OPS11X_WORKSPACE_ROOTS;
  } else {
    process.env.OPS11X_WORKSPACE_ROOTS = roots;
  }
  try {
    return await fn();
  } finally {
    if (previous === undefined) {
      delete process.env.OPS11X_WORKSPACE_ROOTS;
    } else {
      process.env.OPS11X_WORKSPACE_ROOTS = previous;
    }
  }
}

describe("@sinfallas/mcp-ops-11x SDK contract & security suite", () => {
  it("REQ-038: exposes exactly 8 strictly RO/plan/gate tools via real InMemoryTransport", async () => {
    const server = createOpsMcpServer();
    const client = new Client({ name: "ops11x-test-client", version: "1.0.0" });
    const [clientTransport, serverTransport] =
      InMemoryTransport.createLinkedPair();

    await Promise.all([
      server.connect(serverTransport),
      client.connect(clientTransport),
    ]);

    const listed = await client.listTools();
    const names = listed.tools.map((t) => t.name).sort();
    assert.equal(names.length, 9);
    assert.ok(names.length <= MAX_ALLOWED_MCP_TOOLS);
    assert.deepEqual(names, [...OPS11X_MCP_TOOL_NAMES].sort());

    for (const tool of listed.tools) {
      if (tool.name === "bootstrap_or_merge_ops") {
        assert.deepEqual(tool.annotations, {
          readOnlyHint: false,
          idempotentHint: true,
          destructiveHint: false,
          openWorldHint: false,
        });
      } else if (
        tool.name === "audit_live_drift" ||
        tool.name === "verify_live_deployment"
      ) {
        assert.deepEqual(tool.annotations, {
          readOnlyHint: true,
          openWorldHint: true,
        });
      } else {
        assert.deepEqual(tool.annotations, {
          readOnlyHint: true,
          openWorldHint: false,
        });
      }
    }

    const ws = makeTempWorkspace();
    const bootDir = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-boot-"));
    try {
      await withWorkspaceRoots(`${ws}:${bootDir}`, async () => {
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
      const auditSummaryText = getTextPayload(auditRes);
      assert.ok(Buffer.byteLength(auditSummaryText, "utf-8") <= 2048);
      assert.equal(auditSummaryText.includes("\x1b["), false);
      const auditSummary = JSON.parse(auditSummaryText);
      assert.equal(auditSummary.total, 0);
      assert.equal(auditSummary.blocking, 0);
      assert.equal(
        fs.existsSync(path.join(ws, auditSummary.report_path)),
        true,
      );

      const auditFullRes = await client.callTool({
        name: "audit_infra_hardening",
        arguments: { workspace_path: ws, detail: "full" },
      });
      const sarif = JSON.parse(getTextPayload(auditFullRes));
      assert.equal(sarif.version, "2.1.0");
      assert.equal(sarif.runs[0].results.length, 0);

      const prevHmac = process.env.QA11X_ATTESTATION_HMAC_KEY;
      process.env.QA11X_ATTESTATION_HMAC_KEY = TEST_HMAC_KEY;
      let gateRes: Record<string, unknown>;
      try {
        gateRes = await client.callTool({
          name: "evaluate_deploy_gate",
          arguments: {
            workspace_path: ws,
            topology_path: "client-topology.json",
            target_app: "qa-11x-hub",
            image_digest: DIGEST_NEW,
            rollback_digest: DIGEST_OLD,
            attestation_path: ".agents/artifacts/pr_verdict_attestation.json",
            fleet_lock_path: "fleet.lock.json",
            dr_receipt_path: "dr_restore_report.json",
            backup_verified: true,
          },
        });
      } finally {
        if (prevHmac === undefined) {
          delete process.env.QA11X_ATTESTATION_HMAC_KEY;
        } else {
          process.env.QA11X_ATTESTATION_HMAC_KEY = prevHmac;
        }
      }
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

      const omittedBackupRes = await client.callTool({
        name: "evaluate_deploy_gate",
        arguments: {
          workspace_path: ws,
          topology_path: "client-topology.json",
          target_app: "qa-11x-hub",
          image_digest: DIGEST_NEW,
          rollback_digest: DIGEST_OLD,
          attestation_path: ".agents/artifacts/pr_verdict_attestation.json",
          fleet_lock_path: "fleet.lock.json",
        },
      });
      const omittedBackup = JSON.parse(getTextPayload(omittedBackupRes));
      assert.equal(omittedBackup.verdict, "NO_GO");

      // Verify strict Zod schema rejects unexpected properties (REQ-081)
      const strictErrRes = await client.callTool({
        name: "inspect_infra_topology",
        arguments: { workspace_path: ws, unexpected_flag: true },
      });
      assert.equal(strictErrRes.isError, true);

      // Tool #5: bootstrap_or_merge_ops (dry_run default, confirm_local_write fail-closed, 0 overwrites)
      const bootDry = await client.callTool({
        name: "bootstrap_or_merge_ops",
        arguments: {
          workspace_path: bootDir,
          client: "acme-boot",
          provider: "proxmox",
          profile: "zot",
        },
      });
      const bootDryJson = JSON.parse(getTextPayload(bootDry));
      assert.equal(bootDryJson.dry_run, true);
      assert.equal(
        fs.existsSync(path.join(bootDir, "client-topology.yaml")),
        false,
      );

      const bootBlockedMissing = await client.callTool({
        name: "bootstrap_or_merge_ops",
        arguments: {
          workspace_path: bootDir,
          client: "acme-boot",
          provider: "proxmox",
          profile: "zot",
          dry_run: false,
        },
      });
      assert.equal(bootBlockedMissing.isError, true);
      assert.ok(getTextPayload(bootBlockedMissing).includes("OPS-DEPLOY-GATE-01"));
      assert.equal(
        fs.existsSync(path.join(bootDir, "client-topology.yaml")),
        false,
      );

      const bootBlockedFalse = await client.callTool({
        name: "bootstrap_or_merge_ops",
        arguments: {
          workspace_path: bootDir,
          client: "acme-boot",
          provider: "proxmox",
          profile: "zot",
          dry_run: false,
          confirm_local_write: false,
        },
      });
      assert.equal(bootBlockedFalse.isError, true);
      assert.ok(getTextPayload(bootBlockedFalse).includes("OPS-DEPLOY-GATE-01"));
      assert.equal(
        fs.existsSync(path.join(bootDir, "client-topology.yaml")),
        false,
      );

      const bootApply = await client.callTool({
        name: "bootstrap_or_merge_ops",
        arguments: {
          workspace_path: bootDir,
          client: "acme-boot",
          provider: "proxmox",
          profile: "zot",
          dry_run: false,
          confirm_local_write: true,
        },
      });
      const bootApplyJson = JSON.parse(getTextPayload(bootApply));
      assert.equal(bootApplyJson.dry_run, false);
      const topoFile = path.join(bootDir, "client-topology.yaml");
      assert.equal(fs.existsSync(topoFile), true);

      // Zero overwrites of existing files even when confirmed + write_examples_on_conflict
      const sentinel = "# custom operator topology preserved\n";
      fs.writeFileSync(topoFile, sentinel);
      const bootConflict = await client.callTool({
        name: "bootstrap_or_merge_ops",
        arguments: {
          workspace_path: bootDir,
          client: "acme-boot",
          provider: "proxmox",
          profile: "zot",
          dry_run: false,
          confirm_local_write: true,
          write_examples_on_conflict: true,
        },
      });
      const bootConflictJson = JSON.parse(getTextPayload(bootConflict));
      assert.equal(bootConflictJson.dry_run, false);
      assert.equal(fs.readFileSync(topoFile, "utf-8"), sentinel);
      assert.equal(
        fs.existsSync(path.join(bootDir, "client-topology.yaml.ops-11x.example")),
        true,
      );

      // Tool #6: analyze_plan_blast_radius (blocks destructive DB plan + honors verified override)
      fs.writeFileSync(
        path.join(ws, "tfplan.json"),
        JSON.stringify({
          resource_changes: [
            {
              address: "aws_db_instance.prod_pg",
              type: "aws_db_instance",
              change: { actions: ["delete"] },
            },
          ],
        }),
      );
      const blastRes = await client.callTool({
        name: "analyze_plan_blast_radius",
        arguments: { workspace_path: ws, plan_path: "tfplan.json" },
      });
      const blast = JSON.parse(getTextPayload(blastRes));
      assert.equal(blast.risk_level, "DESTRUCTIVE");
      assert.equal(blast.blocked, true);

      const blastOverrideRes = await client.callTool({
        name: "analyze_plan_blast_radius",
        arguments: {
          workspace_path: ws,
          plan_path: "tfplan.json",
          backup_override_verified: true,
        },
      });
      assert.equal(JSON.parse(getTextPayload(blastOverrideRes)).blocked, false);

      // Malformed plan triggers isError: true (REQ-039)
      fs.writeFileSync(path.join(ws, "bad-plan.json"), '{"unknown": 1}');
      const blastBadRes = await client.callTool({
        name: "analyze_plan_blast_radius",
        arguments: { workspace_path: ws, plan_path: "bad-plan.json" },
      });
      assert.equal(blastBadRes.isError, true);

      // Tool #7: verify_dr_backup_restore (unverified without report, verified with fresh report)
      const drMissRes = await client.callTool({
        name: "verify_dr_backup_restore",
        arguments: { workspace_path: ws, topology_path: "client-topology.json" },
      });
      assert.equal(JSON.parse(getTextPayload(drMissRes)).verdict, "UNVERIFIED");

      const h64 = "a".repeat(64);
      const nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
      fs.writeFileSync(
        path.join(ws, "dr_restore_report.json"),
        JSON.stringify({
          schema_version: "1.0.0",
          engine: "postgres17",
          dump_sha256: h64,
          source_dataset_sha256: h64,
          restored_dataset_sha256: h64,
          checksum_match: true,
          row_count_source: 3,
          row_count_restored: 3,
          restore_duration_seconds: 2,
          container_destroyed: true,
          verified_at_utc: nowUtc,
        }),
      );
      const drOkRes = await client.callTool({
        name: "verify_dr_backup_restore",
        arguments: {
          workspace_path: ws,
          topology_path: "client-topology.json",
          report_path: "dr_restore_report.json",
          max_age_hours: 24,
          max_rto_seconds: 60,
        },
      });
      assert.equal(JSON.parse(getTextPayload(drOkRes)).verdict, "VERIFIED");

      // Tool #8: audit_live_drift (offline observed snapshot + anti-SSRF fail-closed)
      fs.writeFileSync(
        path.join(ws, "observed.json"),
        JSON.stringify({
          target: "https://app.example.com",
          tls_version: "TLSv1.3",
          cert_days_remaining: 60,
          headers: {
            "strict-transport-security": "max-age=31536000",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "permissions-policy": "geolocation=()",
            "content-security-policy": "default-src 'self'",
          },
        }),
      );
      const driftRes = await client.callTool({
        name: "audit_live_drift",
        arguments: {
          workspace_path: ws,
          topology_path: "client-topology.json",
          observed_state_path: "observed.json",
          timeout_seconds: 3,
          limit: 10,
          offset: 0,
        },
      });
      const driftSummaryText = getTextPayload(driftRes);
      assert.ok(Buffer.byteLength(driftSummaryText, "utf-8") <= 2048);
      const driftSummary = JSON.parse(driftSummaryText);
      assert.equal(driftSummary.total, 0);

      const driftFullRes = await client.callTool({
        name: "audit_live_drift",
        arguments: {
          workspace_path: ws,
          topology_path: "client-topology.json",
          observed_state_path: "observed.json",
          timeout_seconds: 3,
          detail: "full",
        },
      });
      const driftSarif = JSON.parse(getTextPayload(driftFullRes));
      assert.equal(driftSarif.version, "2.1.0");
      assert.equal(driftSarif.runs[0].results.length, 0);

      const ssrfRes = await client.callTool({
        name: "audit_live_drift",
        arguments: {
          workspace_path: ws,
          topology_path: "client-topology.json",
          target_url: "https://169.254.169.254/latest/meta-data/",
          allow_live_ro: true,
        },
      });
      assert.equal(ssrfRes.isError, true);
      assert.ok(getTextPayload(ssrfRes).includes("SSRF_BLOCKED"));
      });
    } finally {
      await client.close();
      await server.close();
      fs.rmSync(ws, { recursive: true, force: true });
      fs.rmSync(bootDir, { recursive: true, force: true });
    }
  });

  it("REQ-022 REQ-039: blocks path traversal ('..') and symlink escape fail-closed (SEC-PATH-01)", async () => {
    const ws = makeTempWorkspace();
    const outside = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-outside-"));
    const secretFile = path.join(outside, "secret.txt");
    fs.writeFileSync(secretFile, "outside");
    const linkPath = path.join(ws, "escape-link.json");
    fs.symlinkSync(secretFile, linkPath);
    const danglingEscape = path.join(ws, "dangling-escape.json");
    fs.symlinkSync(path.join(outside, "does-not-exist-yet.json"), danglingEscape);

    const symlinkWorkspaceEscape = path.join(ws, "escape-ws-link");
    fs.symlinkSync(outside, symlinkWorkspaceEscape);

    const server = createOpsMcpServer();
    const client = new Client({ name: "sec-client", version: "1.0.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);

    try {
      // H-08: Default OPS11X_WORKSPACE_ROOTS=[process.cwd()] rejects external os.tmpdir() fail-closed
      await withWorkspaceRoots(undefined, async () => {
        assert.equal(
          resolveSafeWorkspaceRoot(process.cwd()),
          fs.realpathSync(process.cwd()),
        );
        assert.throws(() => resolveSafeWorkspaceRoot(ws), PathSecurityError);
        const deniedRes = await client.callTool({
          name: "inspect_infra_topology",
          arguments: { workspace_path: ws },
        });
        assert.equal(deniedRes.isError, true);
        assert.ok(getTextPayload(deniedRes).includes("SEC-PATH-01"));
      });

      // H-08: Empty or invalid OPS11X_WORKSPACE_ROOTS fails closed
      await withWorkspaceRoots("", async () => {
        assert.throws(() => getAllowedWorkspaceRoots(), PathSecurityError);
        assert.throws(() => resolveSafeWorkspaceRoot(ws), PathSecurityError);
      });
      await withWorkspaceRoots("/nonexistent-ops11x-root:../bad", async () => {
        assert.throws(() => getAllowedWorkspaceRoots(), PathSecurityError);
      });

      await withWorkspaceRoots(ws, async () => {
        assert.throws(() => resolveSafeWorkspaceRoot(""), PathSecurityError);
        assert.throws(() => resolveSafeWorkspaceRoot("../etc"), PathSecurityError);
        assert.throws(
          () => resolveSafeWorkspaceRoot(path.join(ws, "nonexistent-dir")),
          PathSecurityError,
        );
        assert.throws(() => resolveSafeWorkspaceRoot(outside), PathSecurityError);
        assert.throws(
          () => resolveSafeWorkspaceRoot(symlinkWorkspaceEscape),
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
        assert.throws(
          () => resolveSafeWorkspaceFile(ws, "dangling-escape.json"),
          PathSecurityError,
        );
        assert.equal(
          resolveSafeWorkspaceFile(ws, "nested/new-file.json"),
          path.join(fs.realpathSync(ws), "nested", "new-file.json"),
        );
        const loopA = path.join(ws, "loop-a");
        const loopB = path.join(ws, "loop-b");
        fs.symlinkSync(loopB, loopA);
        fs.symlinkSync(loopA, loopB);
        assert.throws(
          () => resolveSafeWorkspaceFile(ws, "loop-a"),
          PathSecurityError,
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
          {
            name: "bootstrap_or_merge_ops",
            arguments: {
              workspace_path: "../outside-dir",
              client: "acme-sec",
            },
          },
          {
            name: "analyze_plan_blast_radius",
            arguments: {
              workspace_path: ws,
              plan_path: "escape-link.json",
            },
          },
          {
            name: "verify_dr_backup_restore",
            arguments: {
              workspace_path: ws,
              topology_path: "client-topology.json",
              report_path: "../escape.json",
            },
          },
          {
            name: "audit_live_drift",
            arguments: {
              workspace_path: ws,
              topology_path: "escape-link.json",
              observed_state_path: "observed.json",
            },
          },
        ]) {
          const res = await client.callTool(toolCall);
          assert.equal(res.isError, true);
          assert.ok(getTextPayload(res).includes("SEC-PATH-01"));
        }
      });
    } finally {
      await client.close();
      await server.close();
      fs.rmSync(ws, { recursive: true, force: true });
      fs.rmSync(outside, { recursive: true, force: true });
    }
  });

  it("REQ-021, REQ-022 & REQ-071: rejects disallowed engine modules, enforces Dual UX (--json/exit 2), and exits 0 on interactive TTY (QA-CLI-TTY-01)", async () => {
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

    const jsonOut: string[] = [];
    const rcJson = await runCli({
      argv: ["--json"],
      isTTY: false,
      writeStdout: (s) => jsonOut.push(s),
      startStdio: async () => {
        throw new Error("should not start stdio on --json");
      },
    });
    assert.equal(rcJson, 0);
    const catalog = JSON.parse(jsonOut.join(""));
    assert.equal(catalog.diagnostic_code, "OPS-MCP-000");
    assert.equal(catalog.tools_count, 9);
    assert.equal(catalog.tools_ceiling, 9);

    const errOut: string[] = [];
    const rcBad = await runCli({
      argv: ["--invalid-flag"],
      isTTY: false,
      writeStdout: (s) => errOut.push(s),
      startStdio: async () => {
        throw new Error("should not start stdio on invalid flag");
      },
    });
    assert.equal(rcBad, 2);
    const errPayload = JSON.parse(errOut.join(""));
    assert.equal(errPayload.diagnostic_code, "OPS-CLI-001");
  });

  it("REQ-056: preserves exact 8/8 MCP ceiling while surfacing M3 observability/anonymization and OPS-PII/OPS-OBS SARIF", async () => {
    const server = createOpsMcpServer();
    const client = new Client({ name: "ops11x-m3-client", version: "1.0.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);

    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-m3-mcp-"));
    try {
      await withWorkspaceRoots(ws, async () => {
      const listed = await client.listTools();
      assert.equal(listed.tools.length, 9);
      assert.equal(listed.tools.length, MAX_ALLOWED_MCP_TOOLS);

      fs.writeFileSync(
        path.join(ws, "client-topology.json"),
        JSON.stringify({
          schema_version: "1.0",
          client: "acme-m3",
          environment: "staging",
          provider: "proxmox",
          deploy_trigger: { mode: "semaphore_api", require_manual_gate: true },
          artifact_delivery: {
            profile: "zot",
            registry_host: "registry.internal",
            require_qa11x_verdict: false,
          },
          proxy: { engine: "traefik", tls_mode: "corporate_ca", oshp_headers: true },
          backup: {
            engine: "restic",
            target: "sftp://backup.internal/acme",
            verify_restore_cron: "0 4 * * 0",
            logical_dump: "pg_dump",
          },
          observability: {
            enabled: true,
            metrics: "victoriametrics",
            logs: "victorialogs",
            errors: "glitchtip",
            ips: "crowdsec",
            hosts: "beszel",
            ram_budget_mb: 928,
          },
          anonymization: {
            engine: "greenmask",
            sops_seed_encrypted: true,
            subset_enabled: true,
            target_environment: "staging",
          },
          nodes: [
            {
              name: "obs-01",
              address: "10.20.0.10",
              roles: ["observability"],
              spec: { cpu: 2, ram_mb: 1024, disk_gb: 20 },
            },
            {
              name: "app-01",
              address: "10.20.0.20",
              roles: ["target_host"],
              spec: { cpu: 2, ram_mb: 2048, disk_gb: 40 },
            },
          ],
        }),
      );
      const inspectRes = await client.callTool({
        name: "inspect_infra_topology",
        arguments: { workspace_path: ws, topology_path: "client-topology.json" },
      });
      const inspectData = JSON.parse(getTextPayload(inspectRes));
      assert.equal(inspectData.observability.ram_budget_mb, 928);
      assert.equal(inspectData.anonymization.engine, "greenmask");

      fs.writeFileSync(
        path.join(ws, "greenmask.yaml"),
        'dump:\n  transformation:\n    - params:\n        salt: "raw-cleartext-seed"\n',
      );
      fs.writeFileSync(
        path.join(ws, "staging-seed.sql"),
        "INSERT INTO users VALUES ('jane@real-domain.org', '123-45-6789');\n",
      );
      fs.writeFileSync(
        path.join(ws, "docker-compose.obs.yml"),
        [
          "services:",
          "  victoriametrics:",
          `    image: "victoriametrics/victoria-metrics@${DIGEST_NEW}"`,
          "    read_only: true",
          '    cap_drop: ["ALL"]',
          "    mem_limit: 1536m",
          '    ports: ["0.0.0.0:8428:8428"]',
          "  crowdsec:",
          `    image: "crowdsecurity/crowdsec@${DIGEST_OLD}"`,
          "    read_only: true",
          '    cap_drop: ["ALL"]',
          "    mem_limit: 128m",
          '    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro"]',
        ].join("\n") + "\n",
      );

      const auditRes = await client.callTool({
        name: "audit_infra_hardening",
        arguments: { workspace_path: ws, detail: "full" },
      });
      const sarifText = getTextPayload(auditRes);
      const sarif = JSON.parse(sarifText);
      const ruleIds = new Set(
        sarif.runs[0].results.map((r: { ruleId: string }) => r.ruleId),
      );
      for (const expected of [
        "OPS-PII-001",
        "OPS-PII-002",
        "OPS-OBS-001",
        "OPS-OBS-002",
        "OPS-OBS-003",
      ]) {
        assert.ok(ruleIds.has(expected), `Missing ${expected}`);
      }
      assert.equal(sarifText.includes("jane@real-domain.org"), false);
      assert.equal(sarifText.includes("123-45-6789"), false);
      assert.equal(sarifText.includes("raw-cleartext-seed"), false);
      });
    } finally {
      await client.close();
      await server.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it("REQ-068 & REQ-070: verifies v1.0.0 frozen 8/8 MCP catalog SHA-256 and M4 K8s/AI-Gateway auditing", async () => {
    const server = createOpsMcpServer();
    const client = new Client({ name: "ops11x-v100-client", version: "1.0.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);

    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-m4-mcp-"));
    try {
      await withWorkspaceRoots(ws, async () => {
      const listed = await client.listTools();
      const sortedNames = listed.tools.map((t) => t.name).sort();
      assert.equal(sortedNames.length, 9);
      assert.equal(sortedNames.length, MAX_ALLOWED_MCP_TOOLS);

      const repoRoot = path.resolve(__dirname, "..", "..", "..");
      const freezeV1 = JSON.parse(
        fs.readFileSync(
          path.join(repoRoot, "contracts", "v1.0.0-freeze.json"),
          "utf-8",
        ),
      );
      assert.equal(freezeV1.release, "v1.0.0");
      assert.equal(freezeV1.mcp_tools_ceiling, 8);

      const freezeV2 = JSON.parse(
        fs.readFileSync(
          path.join(repoRoot, "contracts", "v2.0.0-freeze.json"),
          "utf-8",
        ),
      );
      assert.equal(freezeV2.release, "v2.0.0");

      const freeze = JSON.parse(
        fs.readFileSync(
          path.join(repoRoot, "contracts", "v2.1.0-freeze.json"),
          "utf-8",
        ),
      );
      const liveSha = crypto
        .createHash("sha256")
        .update(JSON.stringify(sortedNames))
        .digest("hex");
      assert.equal(freeze.release, "v2.1.0");
      assert.equal(freeze.mcp_tools_ceiling, 9);
      assert.equal(liveSha, freeze.mcp_tools_catalog_sha256);

      fs.writeFileSync(
        path.join(ws, "client-topology.json"),
        JSON.stringify({
          schema_version: "1.0",
          client: "acme-v100",
          environment: "production",
          provider: "ssh_existing",
          deploy_trigger: { mode: "semaphore_api", require_manual_gate: true },
          artifact_delivery: { profile: "gitlab_registry", require_qa11x_verdict: false },
          proxy: { engine: "traefik", tls_mode: "corporate_ca", oshp_headers: true },
          backup: {
            engine: "restic",
            target: "sftp://backup.internal/acme",
            verify_restore_cron: "0 4 * * 0",
            logical_dump: "pg_dump",
          },
          kubernetes: {
            enabled: true,
            distro: "k3s",
            gitops_engine: "argocd",
            pod_security_standard: "restricted",
            ingress_class: "traefik",
          },
          ai_gateway: {
            enabled: true,
            local_runtime: "ollama",
            gateway_engine: "bifrost",
            sops_secrets_encrypted: true,
            metrics_enabled: true,
            require_budget_caps: true,
          },
          nodes: [
            { name: "k8s-01", address: "10.30.0.10", roles: ["k8s_control", "k8s_worker"] },
            { name: "ai-01", address: "10.30.0.20", roles: ["ai_gateway"] },
          ],
        }),
      );
      const inspectRes = await client.callTool({
        name: "inspect_infra_topology",
        arguments: { workspace_path: ws, topology_path: "client-topology.json" },
      });
      const inspectJson = JSON.parse(getTextPayload(inspectRes));
      assert.equal(inspectJson.kubernetes.pod_security_standard, "restricted");
      assert.equal(inspectJson.ai_gateway.gateway_engine, "bifrost");

      fs.writeFileSync(
        path.join(ws, "k8s-bad.yaml"),
        [
          "apiVersion: apps/v1",
          "kind: Deployment",
          "metadata:",
          "  name: bad-app",
          "spec:",
          "  template:",
          "    spec:",
          "      hostNetwork: true",
          "      containers:",
          "        - name: web",
          '          image: "nginx:latest"',
          "          securityContext:",
          "            privileged: true",
          "---",
          "apiVersion: argoproj.io/v1alpha1",
          "kind: Application",
          "metadata:",
          "  name: web-prod",
          "spec:",
          "  syncPolicy:",
          "    automated:",
          "      selfHeal: true",
        ].join("\n") + "\n",
      );
      fs.writeFileSync(
        path.join(ws, "docker-compose.ai.yml"),
        [
          "services:",
          "  litellm:",
          `    image: "ghcr.io/berriai/litellm@${DIGEST_NEW}"`,
          "    read_only: true",
          '    cap_drop: ["ALL"]',
          '    ports: ["0.0.0.0:11434:11434"]',
        ].join("\n") + "\n",
      );
      fs.writeFileSync(
        path.join(ws, "bifrost-config.json"),
        JSON.stringify({
          gateway: "bifrost",
          budget_usd_monthly: 0,
          providers: { cloud: { api_key: "fake-leaked-provider-secret-999" } }, // qa-secret-fixture-ok
        }),
      );

      const auditRes = await client.callTool({
        name: "audit_infra_hardening",
        arguments: { workspace_path: ws, detail: "full" },
      });
      const sarifText = getTextPayload(auditRes);
      const sarif = JSON.parse(sarifText);
      const ruleIds = new Set(
        sarif.runs[0].results.map((r: { ruleId: string }) => r.ruleId),
      );
      for (const expected of [
        "OPS-K8S-001",
        "OPS-K8S-002",
        "OPS-K8S-003",
        "OPS-AI-001",
        "OPS-AI-002",
        "OPS-AI-003",
      ]) {
        assert.ok(ruleIds.has(expected), `Missing ${expected}`);
      }
      assert.equal(sarifText.includes("fake-leaked-provider-secret-999"), false);
      });
    } finally {
      await client.close();
      await server.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it("REQ-077 & REQ-079: enforces OPS-AI-TOKEN-ECON-01 MCP tools/list ceiling, description budgets, and <= 8 KB truncated FAIL summary", async () => {
    const server = createOpsMcpServer();
    const client = new Client({ name: "ops11x-tok-client", version: "1.0.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);

    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-tok-mcp-"));
    try {
      await withWorkspaceRoots(ws, async () => {
      const listed = await client.listTools();
      assert.equal(listed.tools.length, 9);
      const listBytes = Buffer.byteLength(JSON.stringify(listed.tools), "utf-8");
      assert.ok(listBytes <= 6144, `MCP tools/list exceeded 6 KB: ${listBytes}`);
      for (const tool of listed.tools) {
        assert.ok(
          (tool.description ?? "").length <= 160,
          `Tool ${tool.name} description > 160 chars`,
        );
        const props = (tool.inputSchema.properties ?? {}) as Record<
          string,
          { description?: string }
        >;
        for (const [pname, pschema] of Object.entries(props)) {
          assert.ok(
            (pschema.description ?? "").length <= 80,
            `Param ${tool.name}.${pname} description > 80 chars`,
          );
        }
      }

      const lines = ["services:"];
      for (let i = 0; i < 25; i++) {
        lines.push(`  svc${i}:`, '    image: "nginx:latest"', "    privileged: true");
      }
      fs.writeFileSync(path.join(ws, "docker-compose.yml"), `${lines.join("\n")}\n`);

      const failRes = await client.callTool({
        name: "audit_infra_hardening",
        arguments: { workspace_path: ws },
      });
      const failText = getTextPayload(failRes);
      assert.equal(failText.includes("\x1b["), false);
      assert.ok(
        Buffer.byteLength(failText, "utf-8") <= 8192,
        `MCP FAIL summary exceeded 8 KB: ${Buffer.byteLength(failText, "utf-8")}`,
      );
      const failJson = JSON.parse(failText);
      assert.equal(failJson.truncated, true);
      assert.ok(failJson.remaining > 0);
      assert.equal(failJson.findings.length, 15);
      assert.equal(fs.existsSync(path.join(ws, failJson.report_path)), true);

      const auditFail = await client.callTool({
        name: "inspect_infra_topology",
        arguments: { workspace_path: ws, topology_path: "missing.json" },
      });
      assert.equal(auditFail.isError, true);

      const pageRes = await client.callTool({
        name: "audit_infra_hardening",
        arguments: { workspace_path: ws, limit: 5, offset: 5 },
      });
      const pageJson = JSON.parse(getTextPayload(pageRes));
      assert.equal(pageJson.findings.length, 5);
      assert.equal(pageJson.offset, 5);
      });
    } finally {
      await client.close();
      await server.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it("REQ-081: resolves Python engine asynchronously with minimal env allowlist, X_OK, safe shebangs, and real index.js CLI check", async () => {
    const tmp = fs.mkdtempSync(
      path.join(path.resolve(__dirname, "..", ".."), ".bridge-tmp-"),
    );
    try {
      const binDir = path.join(tmp, "bin");
      fs.mkdirSync(binDir, { recursive: true });
      const fakePython = path.join(binDir, "python3.14");
      fs.writeFileSync(fakePython, "#!/bin/sh\nexit 0\n");
      fs.chmodSync(fakePython, 0o755);

      const nonExec = path.join(binDir, "ops-noexec");
      fs.writeFileSync(nonExec, "#!/bin/sh\n");
      fs.chmodSync(nonExec, 0o644);

      const spacedDir = path.join(tmp, "venv with spaces");
      fs.mkdirSync(spacedDir, { recursive: true });
      const spacedPython = path.join(spacedDir, "python3.12");
      fs.writeFileSync(spacedPython, "#!/bin/sh\nexit 0\n");
      fs.chmodSync(spacedPython, 0o755);
      const spacedCli = path.join(binDir, "ops-spaced");
      fs.writeFileSync(spacedCli, `#!${spacedPython} -sE\n`);
      fs.chmodSync(spacedCli, 0o755);
      const quotedCli = path.join(binDir, "ops-quoted");
      fs.writeFileSync(quotedCli, `#!"${spacedPython}"\n`);
      fs.chmodSync(quotedCli, 0o755);

      const nonPyExe = path.join(binDir, "sh-stub");
      fs.writeFileSync(nonPyExe, "#!/bin/sh\n");
      fs.chmodSync(nonPyExe, 0o755);
      const nonPyCli = path.join(binDir, "ops-sh");
      fs.writeFileSync(nonPyCli, `#!${nonPyExe}\n`);
      fs.chmodSync(nonPyCli, 0o755);

      const cliScript = path.join(binDir, "ops-11x");
      fs.writeFileSync(cliScript, `#!${fakePython}\nimport sys\n`);
      fs.chmodSync(cliScript, 0o755);

      const envShebangScript = path.join(binDir, "ops-env");
      fs.writeFileSync(envShebangScript, "#!/usr/bin/env python3\n");
      const noShebangScript = path.join(binDir, "ops-plain");
      fs.writeFileSync(noShebangScript, "echo hi\n");
      const emptyShebang = path.join(binDir, "ops-empty-sb");
      fs.writeFileSync(emptyShebang, "#!   \n");
      const badQuoteShebang = path.join(binDir, "ops-bad-quote");
      fs.writeFileSync(badQuoteShebang, '#!"/unclosed/path\n');

      assert.equal(findExecutableInPath("ops-11x", ""), null);
      assert.equal(findExecutableInPath("ops-noexec", binDir), null);
      assert.equal(findExecutableInPath("ops-11x", "relative/bin"), null);
      assert.equal(
        findExecutableInPath("ops-11x", `${path.delimiter}${binDir}`),
        cliScript,
      );
      assert.equal(parsePythonShebang(cliScript), fakePython);
      assert.equal(parsePythonShebang(spacedCli), spacedPython);
      assert.equal(parsePythonShebang(quotedCli), spacedPython);
      assert.equal(parsePythonShebang(nonPyCli), null);
      assert.equal(parsePythonShebang(envShebangScript), null);
      assert.equal(parsePythonShebang(noShebangScript), null);
      assert.equal(parsePythonShebang(emptyShebang), null);
      assert.equal(parsePythonShebang(badQuoteShebang), null);
      assert.equal(parsePythonShebang(path.join(tmp, "missing")), null);

      const override = resolvePythonRuntime(tmp, {
        OPS11X_PYTHON_BIN: ` ${fakePython} `,
      });
      assert.deepEqual(override, {
        pythonBin: fakePython,
        useRepoPythonPath: false,
      });

      const fromShebang = resolvePythonRuntime(tmp, { PATH: binDir });
      assert.deepEqual(fromShebang, {
        pythonBin: fakePython,
        useRepoPythonPath: false,
      });

      const fallback = resolvePythonRuntime(tmp, {
        PATH: path.join(tmp, "empty"),
      });
      assert.deepEqual(fallback, {
        pythonBin: "python3",
        useRepoPythonPath: false,
      });

      const fakeRepo = path.join(tmp, "repo");
      fs.mkdirSync(path.join(fakeRepo, "engine"), { recursive: true });
      fs.writeFileSync(path.join(fakeRepo, "engine", "__init__.py"), "");
      const fromRepo = resolvePythonRuntime(fakeRepo, { PATH: binDir });
      assert.deepEqual(fromRepo, {
        pythonBin: fakePython,
        useRepoPythonPath: true,
      });
      const fromRepoEmpty = resolvePythonRuntime(fakeRepo, { PATH: "" });
      assert.deepEqual(fromRepoEmpty, {
        pythonBin: "python3",
        useRepoPythonPath: true,
      });

      // Deterministic missing-engine test using empty PATH + OPS11X_PYTHON_BIN pointing to stub failing with No module named engine
      const stubMissingDir = path.join(tmp, "stub-missing");
      const stubEnvDir = path.join(tmp, "stub-env");
      const stubLongDir = path.join(tmp, "stub-long");
      const stubVanishDir = path.join(tmp, "stub-vanish");
      for (const dir of [stubMissingDir, stubEnvDir, stubLongDir, stubVanishDir]) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const failStub = path.join(stubMissingDir, "python3");
      fs.writeFileSync(
        failStub,
        "#!/bin/sh\necho \"No module named 'engine' secret_token=abc123456\" >&2\nexit 1\n",
      );
      fs.chmodSync(failStub, 0o755);
      const missingExec = createPythonEngineExecutor(tmp, {
        PATH: binDir,
        OPS11X_PYTHON_BIN: failStub,
        SECRET_HOST_TOKEN: "must-not-leak",
        PYTHONPATH: "/evil",
      });
      const missingRes = await missingExec("engine.inspect_topology", ["--help"]);
      assert.equal(missingRes.exitCode, 1);
      assert.match(missingRes.stderr, /uv tool install ops-11x/);
      assert.ok(missingRes.stderr.includes("[REDACTED_SEC06]"));
      assert.equal(missingRes.stderr.includes("abc123456"), false);

      // Verify childEnv strips SECRET_HOST_TOKEN and PYTHONPATH when useRepoPythonPath=false
      const envProbe = path.join(stubEnvDir, "python3");
      fs.writeFileSync(
        envProbe,
        '#!/bin/sh\nprintf "SEC=%s|PY=%s" "${SECRET_HOST_TOKEN:-unset}" "${PYTHONPATH:-unset}"\n',
      );
      fs.chmodSync(envProbe, 0o755);
      const envExec = createPythonEngineExecutor(tmp, {
        PATH: binDir,
        OPS11X_PYTHON_BIN: envProbe,
        SECRET_HOST_TOKEN: "must-not-leak",
        PYTHONPATH: "/evil",
      });
      const envRes = await envExec("engine.inspect_topology", []);
      assert.equal(envRes.exitCode, 0);
      assert.equal(envRes.stdout, "SEC=unset|PY=unset");

      // Disallowed / missing OPS11X_PYTHON_BIN rejected fail-closed; vanishing valid binary returns exitCode 1
      assert.throws(
        () =>
          createPythonEngineExecutor(tmp, {
            PATH: binDir,
            OPS11X_PYTHON_BIN: path.join(binDir, "does-not-exist-py"),
          }),
        /Invalid or disallowed OPS11X_PYTHON_BIN/,
      );
      const vanishBin = path.join(stubVanishDir, "python3");
      fs.writeFileSync(vanishBin, "#!/bin/sh\nexit 0\n");
      fs.chmodSync(vanishBin, 0o755);
      const badBinExec = createPythonEngineExecutor(tmp, {
        PATH: binDir,
        OPS11X_PYTHON_BIN: vanishBin,
      });
      fs.unlinkSync(vanishBin);
      const badBinRes = await badBinExec("engine.inspect_topology", []);
      assert.equal(badBinRes.exitCode, 1);

      const longErrStub = path.join(stubLongDir, "python3");
      fs.writeFileSync(
        longErrStub,
        `#!/bin/sh\necho "${"X".repeat(2200)}" >&2\nexit 2\n`,
      );
      fs.chmodSync(longErrStub, 0o755);
      const longErrExec = createPythonEngineExecutor(tmp, {
        PATH: binDir,
        OPS11X_PYTHON_BIN: longErrStub,
      });
      const longErrRes = await longErrExec("engine.inspect_topology", []);
      assert.equal(longErrRes.exitCode, 2);
      assert.ok(longErrRes.stderr.endsWith("…"));

      // Disallowed module rejected synchronously
      assert.throws(
        () => envExec("os.system", []),
        /OPS-DEPLOY-GATE-01: disallowed engine module/,
      );

      // Real child_process test of dist/src/index.js (QA-CLI-TTY-01 & stderr JSON)
      const { execFileSync } = await import("node:child_process");
      const entryJs = path.resolve(__dirname, "..", "src", "index.js");
      const helpOut = execFileSync(process.execPath, [entryJs, "--help"], {
        encoding: "utf-8",
      });
      assert.match(helpOut, /v2\.1\.1/);
      const pkgJson = JSON.parse(
        fs.readFileSync(path.resolve(__dirname, "..", "..", "package.json"), "utf-8"),
      ) as { name: string; version: string; mcpName?: string };
      const srvJson = JSON.parse(
        fs.readFileSync(path.resolve(__dirname, "..", "..", "server.json"), "utf-8"),
      ) as {
        name: string;
        version: string;
        packages: Array<{
          identifier: string;
          version: string;
          environmentVariables?: Array<{
            name: string;
            isRequired?: boolean;
            isSecret?: boolean;
          }>;
        }>;
      };
      assert.equal(pkgJson.mcpName, "io.github.tecno-consultores/mcp-ops-11x");
      assert.equal(srvJson.name, pkgJson.mcpName);
      assert.equal(srvJson.version, pkgJson.version);
      assert.equal(srvJson.packages[0]?.identifier, pkgJson.name);
      assert.equal(srvJson.packages[0]?.version, pkgJson.version);
      const envVars = new Map(
        (srvJson.packages[0]?.environmentVariables ?? []).map((entry) => [
          entry.name,
          entry,
        ]),
      );
      assert.equal(envVars.get("QA11X_ATTESTATION_HMAC_KEY")?.isSecret, true);
      assert.equal(envVars.get("QA11X_ATTESTATION_HMAC_KEY")?.isRequired, false);
      assert.equal(envVars.get("FLEET_SIGNING_KEY")?.isSecret, true);
      assert.equal(envVars.get("FLEET_SIGNING_KEY")?.isRequired, false);
      assert.equal(envVars.get("SSL_CERT_DIR")?.isSecret, false);
      assert.equal(envVars.get("SSL_CERT_DIR")?.isRequired, false);
      assert.equal(envVars.get("SSL_CERT_FILE")?.isSecret, false);
      let badExit = 0;
      let badStderr = "";
      let badStdout = "";
      try {
        execFileSync(process.execPath, [entryJs, "--bogus-flag"], {
          encoding: "utf-8",
        });
      } catch (err: unknown) {
        const e = err as { status?: number; stderr?: string; stdout?: string };
        badExit = e.status ?? -1;
        badStderr = String(e.stderr ?? "");
        badStdout = String(e.stdout ?? "");
      }
      assert.equal(badExit, 2);
      assert.equal(badStdout, "");
      assert.match(badStderr, /OPS-CLI-001/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("REQ-081: handles non-JSON engine payloads, stderr fallback, and thrown errors across all 8 tools", async () => {
    const ws = makeTempWorkspace();
    const throwingServer = createOpsMcpServer(() => {
      throw new Error("boom-engine");
    });
    const throwingClient = new Client({ name: "throw-client", version: "1.0.0" });
    const [ct1, st1] = InMemoryTransport.createLinkedPair();
    await Promise.all([throwingServer.connect(st1), throwingClient.connect(ct1)]);

    const plainServer = createOpsMcpServer(() => ({
      exitCode: 0,
      stdout: "plain non-json text",
      stderr: "",
    }));
    const plainClient = new Client({ name: "plain-client", version: "1.0.0" });
    const [ct2, st2] = InMemoryTransport.createLinkedPair();
    await Promise.all([plainServer.connect(st2), plainClient.connect(ct2)]);

    const emptyErrServer = createOpsMcpServer(() => ({
      exitCode: 1,
      stdout: "",
      stderr: "stderr-only-failure",
    }));
    const emptyErrClient = new Client({ name: "err-client", version: "1.0.0" });
    const [ct3, st3] = InMemoryTransport.createLinkedPair();
    await Promise.all([emptyErrServer.connect(st3), emptyErrClient.connect(ct3)]);

    try {
      await withWorkspaceRoots(ws, async () => {
        const plainRes = await plainClient.callTool({
          name: "inspect_infra_topology",
          arguments: { workspace_path: ws },
        });
        assert.equal(getTextPayload(plainRes), "plain non-json text");

        const nonErrCalls = [
          { name: "inspect_infra_topology", arguments: { workspace_path: ws } },
          { name: "audit_infra_hardening", arguments: { workspace_path: ws } },
          {
            name: "evaluate_deploy_gate",
            arguments: {
              workspace_path: ws,
              topology_path: "client-topology.json",
              target_app: "hub",
              image_digest: DIGEST_NEW,
            },
          },
          {
            name: "generate_release_runbook",
            arguments: {
              workspace_path: ws,
              topology_path: "client-topology.json",
              verdict_path: "v.json",
            },
          },
          {
            name: "bootstrap_or_merge_ops",
            arguments: { workspace_path: ws, client: "acme-err" },
          },
          {
            name: "analyze_plan_blast_radius",
            arguments: { workspace_path: ws, plan_path: "p.json" },
          },
          {
            name: "verify_dr_backup_restore",
            arguments: { workspace_path: ws, topology_path: "client-topology.json" },
          },
          {
            name: "audit_live_drift",
            arguments: { workspace_path: ws, topology_path: "client-topology.json" },
          },
          {
            name: "verify_live_deployment",
            arguments: {
              workspace_path: ws,
              topology_path: "client-topology.json",
              app: "acme-app",
              expected_digest: DIGEST_NEW,
            },
          },
        ];
        for (const call of nonErrCalls) {
          const throwRes = await throwingClient.callTool(call);
          assert.equal(throwRes.isError, true);
          assert.ok(getTextPayload(throwRes).includes("boom-engine"));

          const errRes = await emptyErrClient.callTool(call);
          assert.equal(errRes.isError, true);
          assert.equal(getTextPayload(errRes), "stderr-only-failure");
        }
      });
    } finally {
      await throwingClient.close();
      await throwingServer.close();
      await plainClient.close();
      await plainServer.close();
      await emptyErrClient.close();
      await emptyErrServer.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });

  it("REQ-102: exposes read-only verify_live_deployment (9/9 ceiling) and dual-forge bootstrap_or_merge_ops", async () => {
    const server = createOpsMcpServer();
    const client = new Client({ name: "ops11x-v200-client", version: "2.0.0" });
    const [ct, st] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(st), client.connect(ct)]);

    const ws = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-v200-mcp-"));
    try {
      await withWorkspaceRoots(ws, async () => {
        const bootRes = await client.callTool({
          name: "bootstrap_or_merge_ops",
          arguments: {
            workspace_path: ws,
            client: "acme-v2",
            provider: "proxmox",
            profile: "ghcr",
            forge: "github_actions",
            ci_mode: "standalone",
            dry_run: false,
            confirm_local_write: true,
          },
        });
        assert.equal(bootRes.isError, undefined);
        const bootPayload = JSON.parse(getTextPayload(bootRes));
        assert.equal(bootPayload.provisioner, "mcp-proxmox-rest");
        assert.equal(bootPayload.forge, "github_actions");

        fs.writeFileSync(
          path.join(ws, "observed.json"),
          JSON.stringify({
            containers: [
              {
                name: "acme-v2-app",
                status: "running",
                health: "healthy",
                restart_count: 0,
                image_digest: DIGEST_NEW,
              },
            ],
            rollback_digest: DIGEST_OLD,
            http: {
              status_code: 200,
              tls_version: "TLSv1.3",
              cert_days_remaining: 30,
              headers: {
                "Strict-Transport-Security": "max-age=63072000",
                "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY",
              },
            },
            listening_ports: [{ host: "127.0.0.1", port: 5432 }],
          }),
        );
        fs.writeFileSync(
          path.join(ws, "backup.json"),
          JSON.stringify({
            pbs_backup_coverage: { covered: true, status: "COVERED" },
          }),
        );

        const verifyPass = await client.callTool({
          name: "verify_live_deployment",
          arguments: {
            workspace_path: ws,
            topology_path: "client-topology.yaml",
            app: "acme-v2",
            expected_digest: DIGEST_NEW,
            health_url: "https://api.example.com/health",
            observed_file_path: "observed.json",
            backup_evidence_path: "backup.json",
            allow_live_ro: true,
            timeout_seconds: 2,
          },
        });
        assert.equal(verifyPass.isError, undefined);
        const vp = JSON.parse(getTextPayload(verifyPass));
        assert.equal(vp.verdict, "PASS");
        assert.equal(vp.live_mutations_executed, 0);

        const verifyFail = await client.callTool({
          name: "verify_live_deployment",
          arguments: {
            workspace_path: ws,
            topology_path: "client-topology.yaml",
            app: "acme-v2",
            expected_digest: DIGEST_OLD,
            observed_file_path: "observed.json",
            backup_evidence_path: "backup.json",
          },
        });
        assert.equal(verifyFail.isError, undefined);
        const vf = JSON.parse(getTextPayload(verifyFail));
        assert.equal(vf.verdict, "FAIL");
      });
    } finally {
      await client.close();
      await server.close();
      fs.rmSync(ws, { recursive: true, force: true });
    }
  });
});
