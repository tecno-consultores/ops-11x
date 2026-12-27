// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-110: v2.1.0 MCP hardening tests (IPv6 128-bit SSRF, DNS IP pinning, -P/symlink python, atomic upgrade, real stdio).

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import type { ClientRequest, IncomingMessage, RequestOptions } from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { runDoctorCli } from "../src/doctor";
import {
  createPythonEngineExecutor,
  parsePythonShebang,
  probeInstalledPythonEngineVersion,
  resolvePythonRuntime,
  sanitizeEngineStderr,
} from "../src/engineBridge";
import { runCli } from "../src/index";
import { getAllowedWorkspaceRoots, PathSecurityError, resolveSafeWorkspaceRoot } from "../src/pathGuard";
import { createOpsMcpServer } from "../src/server";
import {
  assertAllowedNpmRegistryUrl,
  isBlockedNonPublicIp,
  PACKAGE_VERSION,
  safeRegistryFetch,
  type PinnedHttpsRequestFn,
} from "../src/updateCheck";
import { findStaleNpxCacheTargets, runUpgradeCli } from "../src/upgrade";

test("REQ-110: 128-bit IPv6 SSRF parser blocks hex-mapped, expanded, 6to4, Teredo, NAT64, site-local, discard", () => {
  const blocked = [
    "::",
    "::1",
    "0:0:0:0:0:0:0:1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:a9fe:a9fe",
    "::127.0.0.1",
    "::7f00:1",
    "2002:7f00:0001::1",
    "2002:0a00:0001::1",
    "2001:0000:4136:e378:8000:63bf:80ff:fffe", // Teredo inverting 0x7f000001 -> 127.0.0.1
    "64:ff9b::127.0.0.1",
    "64:ff9b:1::1",
    "fec0::1",
    "100::1",
    "fc00::1",
    "fe80::1%eth0",
    "ff02::1",
    "2001:db8::1",
    "2001::db8::1",
    "1:2:3:4:5:6:7",
    "zzzz::1",
    "not-an-ip",
  ];
  for (const ip of blocked) {
    assert.equal(isBlockedNonPublicIp(ip), true, `Expected IP to be blocked: ${ip}`);
  }
  assert.equal(isBlockedNonPublicIp("2606:4700:4700::1111"), false);
  assert.equal(isBlockedNonPublicIp("104.16.25.34"), false);
});

test("REQ-110: safeRegistryFetch pins resolved DNS IP on https.request and handles size/timeout/redirect/error", async () => {
  let capturedLookupIp = "";
  let capturedLookupFamily = 0;
  let capturedServername = "";

  const makeMockHttps = (
    handler: (
      opts: RequestOptions,
      cb: (res: IncomingMessage) => void,
      req: EventEmitter & { destroy: (e?: Error) => void; end: () => void },
    ) => void,
  ): PinnedHttpsRequestFn =>
    ((opts: RequestOptions, cb: (res: IncomingMessage) => void) => {
      const req = Object.assign(new EventEmitter(), {
        destroy(err?: Error) {
          if (err) {
            queueMicrotask(() => req.emit("error", err));
          }
        },
        end() {
          queueMicrotask(() => handler(opts, cb, req));
        },
      });
      return req as unknown as ClientRequest;
    }) as unknown as PinnedHttpsRequestFn;

  const okReq = makeMockHttps((opts, cb) => {
    capturedServername = String((opts as Record<string, unknown>).servername ?? "");
    const lookupFn = (opts as Record<string, unknown>).lookup as (
      h: string,
      o: unknown,
      lcb: (err: Error | null, addr: string, fam: number) => void,
    ) => void;
    lookupFn("registry.npmjs.org", {}, (_e, addr, fam) => {
      capturedLookupIp = addr;
      capturedLookupFamily = fam;
    });
    const res = Object.assign(new EventEmitter(), {
      statusCode: 200,
      headers: { "content-length": "20" },
      resume() {},
      destroy() {},
    });
    cb(res as unknown as IncomingMessage);
    res.emit("data", Buffer.from('{"version":"2.1.0"}'));
    res.emit("end");
  });

  const ok = await safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
    dnsLookupFn: async () => [{ address: "104.16.25.34" }],
    httpsRequestFn: okReq,
  });
  assert.equal(ok.status, 200);
  assert.equal(capturedLookupIp, "104.16.25.34");
  assert.equal(capturedLookupFamily, 4);
  assert.equal(capturedServername, "registry.npmjs.org");

  // IPv6 pinned lookup + redirect + content-length oversized + streaming oversized + timeout
  let calls = 0;
  const redirReq = makeMockHttps((_opts, cb) => {
    calls += 1;
    if (calls === 1) {
      const res = Object.assign(new EventEmitter(), {
        statusCode: 302,
        headers: { location: "https://registry.npmjs.org/@sinfallas/mcp-ops-11x/latest" },
        resume() {},
        destroy() {},
      });
      cb(res as unknown as IncomingMessage);
      return;
    }
    const res = Object.assign(new EventEmitter(), {
      statusCode: 200,
      headers: {},
      resume() {},
      destroy() {},
    });
    cb(res as unknown as IncomingMessage);
    res.emit("data", '{"version":"2.1.0"}');
    res.emit("end");
  });
  const redirRes = await safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
    dnsLookupFn: async () => [{ address: "2606:4700::1111" }],
    httpsRequestFn: redirReq,
    allowedRedirectValidator: assertAllowedNpmRegistryUrl,
  });
  assert.equal(redirRes.status, 200);
  assert.equal(calls, 2);

  // Oversized content-length rejected
  const bigHeaderReq = makeMockHttps((_opts, cb) => {
    const res = Object.assign(new EventEmitter(), {
      statusCode: 200,
      headers: { "content-length": "999999" },
      resume() {},
      destroy() {},
    });
    cb(res as unknown as IncomingMessage);
  });
  await assert.rejects(
    safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
      maxBytes: 100,
      dnsLookupFn: async () => [{ address: "104.16.25.34" }],
      httpsRequestFn: bigHeaderReq,
    }),
    /RESPONSE_TOO_LARGE/,
  );

  // Oversized stream rejected
  const bigStreamReq = makeMockHttps((_opts, cb) => {
    const res = Object.assign(new EventEmitter(), {
      statusCode: 200,
      headers: {},
      resume() {},
      destroy() {},
    });
    cb(res as unknown as IncomingMessage);
    res.emit("data", Buffer.alloc(150, 65));
  });
  await assert.rejects(
    safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
      maxBytes: 100,
      dnsLookupFn: async () => [{ address: "104.16.25.34" }],
      httpsRequestFn: bigStreamReq,
    }),
    /RESPONSE_TOO_LARGE/,
  );

  // Timeout rejected
  const timeoutReq = makeMockHttps((_opts, _cb, req) => {
    req.emit("timeout");
  });
  await assert.rejects(
    safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
      dnsLookupFn: async () => [{ address: "104.16.25.34" }],
      httpsRequestFn: timeoutReq,
    }),
    /timed out/,
  );

  // Malformed redirect Location throws SSRF_BLOCKED
  await assert.rejects(
    safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
      dnsLookupFn: async () => [{ address: "104.16.25.34" }],
      allowedRedirectValidator: assertAllowedNpmRegistryUrl,
      fetchFn: async () =>
        new Response("", { status: 302, headers: { location: "http://[::invalid" } }),
    }),
    /SSRF_BLOCKED/,
  );
});

test("REQ-110: engineBridge rejects python3->/bin/sh symlink, parses polyglot shebangs, redacts secrets, probes version", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-bridge-v210-"));
  const repoRoot = path.resolve(__dirname, "..", "..", "..");
  const realPython = resolvePythonRuntime(repoRoot).pythonBin;
  try {
    // Symlink named python3 pointing to /bin/sh MUST be rejected
    const fakePy = path.join(tmp, "python3");
    fs.symlinkSync("/bin/sh", fakePy);
    assert.throws(
      () => resolvePythonRuntime(tmp, { OPS11X_PYTHON_BIN: fakePy }),
      /Invalid or disallowed OPS11X_PYTHON_BIN/,
    );

    // /usr/bin/env shebang returns null (anti-PATH-hijack REQ-081)
    const envScript = path.join(tmp, "env-ops");
    fs.writeFileSync(envScript, "#!/usr/bin/env python3\n");
    assert.equal(parsePythonShebang(envScript), null);

    // Polyglot #!/bin/sh wrapper with absolute python path resolves cleanly; plain sh returns null
    const polyScript = path.join(tmp, "poly-ops");
    fs.writeFileSync(
      polyScript,
      `#!/bin/sh\n'''exec' "${realPython}" "$0" "$@"\n' '''\n`,
    );
    assert.equal(parsePythonShebang(polyScript), realPython);

    const polySingle = path.join(tmp, "poly-single");
    fs.writeFileSync(polySingle, `#!/bin/sh\n'''exec' '${realPython}' "$0"\n`);
    assert.equal(parsePythonShebang(polySingle), realPython);

    const polyBare = path.join(tmp, "poly-bare");
    fs.writeFileSync(polyBare, `#!/bin/sh\n'''exec' ${realPython} "$0"\n`);
    assert.equal(parsePythonShebang(polyBare), realPython);

    const plainSh = path.join(tmp, "plain-sh");
    fs.writeFileSync(plainSh, "#!/bin/sh\necho hi\n");
    assert.equal(parsePythonShebang(plainSh), null);

    // Secret redaction covers glrt-, AIza (35 chars), npm_, hf_, DB URI
    const redacted = sanitizeEngineStderr(
      "glrt-abcdef12345678 AIzaSyD12345678901234567890123456789012 npm_12345678901234567890 postgres://u:supersecret@db/x", // qa-secret-fixture-ok
    );
    assert.equal(redacted.includes("glrt-"), false);
    assert.equal(redacted.includes("AIza"), false);
    assert.equal(redacted.includes("npm_"), false);
    assert.equal(redacted.includes("supersecret"), false);

    // probeInstalledPythonEngineVersion OK against real repo engine & FAIL when engine missing
    const probeOk = await probeInstalledPythonEngineVersion(
      { pythonBin: realPython, useRepoPythonPath: true },
      repoRoot,
      process.env,
    );
    assert.equal(probeOk.ok, true);
    assert.equal(probeOk.version, PACKAGE_VERSION);

    const probeFail = await probeInstalledPythonEngineVersion(
      { pythonBin: realPython, useRepoPythonPath: false },
      tmp,
      process.env,
    );
    assert.equal(probeFail.ok, false);

    // Non-existent python binary sets crashed=true
    const execMissing = createPythonEngineExecutor(tmp, {
      PATH: "",
    });
    const crashRes = await execMissing("engine.inspect_topology", ["--workspace", tmp]);
    assert.equal(crashRes.crashed, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("REQ-110: doctor detects real Python version drift & degraded engine; upgrade --cache-only skips network & guards self/atomicity", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-docupg-v210-"));
  try {
    // doctor detects version_drift_local via probePythonVersionFn
    let docOut = "";
    const rcDoc = await runDoctorCli({
      argv: ["--json"],
      homeDir: tmp,
      env: { npm_config_cache: "" },
      resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: false }),
      probePythonVersionFn: async () => ({ ok: true, version: "2.0.0" }),
      writeStdout: (s) => {
        docOut += s;
      },
      writeStderr: () => {},
    });
    assert.equal(rcDoc, 0);
    const docReport = JSON.parse(docOut);
    assert.equal(docReport.status, "PASS");
    assert.equal(docReport.python_runtime.engine_version, "2.0.0");
    assert.equal(docReport.update_check.version_drift_local, true);

    // doctor reports DEGRADED when Python engine import fails
    let degOut = "";
    await runDoctorCli({
      argv: ["--json"],
      homeDir: tmp,
      resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: false }),
      probePythonVersionFn: async () => ({ ok: false, error: "No module named engine" }),
      writeStdout: (s) => {
        degOut += s;
      },
      writeStderr: () => {},
    });
    assert.equal(JSON.parse(degOut).status, "DEGRADED");

    // upgrade --cache-only skips network without --offline & excludes activePackageDir
    const npxRoot = path.join(tmp, ".npm", "_npx");
    const activeHash = path.join(npxRoot, "active111");
    const staleHash = path.join(npxRoot, "stale222");
    for (const dir of [activeHash, staleHash]) {
      const pkgDir = path.join(dir, "node_modules", "@sinfallas", "mcp-ops-11x", "dist", "src");
      fs.mkdirSync(pkgDir, { recursive: true });
      fs.writeFileSync(
        path.join(dir, "package.json"),
        JSON.stringify({ dependencies: { "@sinfallas/mcp-ops-11x": "2.1.0" } }),
      );
    }
    const activeSrc = path.join(activeHash, "node_modules", "@sinfallas", "mcp-ops-11x", "dist", "src");
    const found = findStaleNpxCacheTargets(tmp, undefined, activeSrc);
    assert.deepEqual(found, [staleHash]);

    let fetchCalled = false;
    let upgOut = "";
    const rcUpg = await runUpgradeCli({
      argv: ["--cache-only", "--json"],
      homeDir: tmp,
      activePackageDir: activeSrc,
      npmFetchFn: async () => {
        fetchCalled = true;
        return new Response("{}", { status: 200 });
      },
      writeStdout: (s) => {
        upgOut += s;
      },
      writeStderr: () => {},
    });
    assert.equal(rcUpg, 0);
    assert.equal(fetchCalled, false);
    const upgReport = JSON.parse(upgOut);
    assert.equal(upgReport.offline, true);
    assert.equal(fs.existsSync(activeHash), true);
    assert.equal(fs.existsSync(staleHash), false);

    // Atomic pre-validation: if 2nd target has symlink, 1st target is NOT deleted
    const cleanHash = path.join(npxRoot, "aaa-clean");
    const badHash = path.join(npxRoot, "zzz-symlink");
    fs.mkdirSync(path.join(cleanHash, "node_modules", "@sinfallas", "mcp-ops-11x"), {
      recursive: true,
    });
    fs.writeFileSync(
      path.join(cleanHash, "package.json"),
      JSON.stringify({ dependencies: { "@sinfallas/mcp-ops-11x": "2.1.0" } }),
    );
    fs.mkdirSync(path.join(badHash, "node_modules", "@sinfallas"), { recursive: true });
    fs.symlinkSync(tmp, path.join(badHash, "node_modules", "@sinfallas", "mcp-ops-11x"));
    fs.writeFileSync(
      path.join(badHash, "package.json"),
      JSON.stringify({ dependencies: { "@sinfallas/mcp-ops-11x": "2.1.0", other: "1.0.0" } }),
    );
    let errText = "";
    const rcAtomic = await runUpgradeCli({
      argv: ["--cache-only", "--json"],
      homeDir: tmp,
      activePackageDir: activeSrc,
      writeStdout: () => {},
      writeStderr: (s) => {
        errText += s;
      },
    });
    assert.equal(rcAtomic, 1);
    assert.match(errText, /SEC-PATH-01/);
    assert.equal(fs.existsSync(cleanHash), true);

    // Non-directory _npx root handled gracefully (readdirSync throws -> [])
    const fileCache = path.join(tmp, "file-cache");
    fs.mkdirSync(fileCache, { recursive: true });
    fs.writeFileSync(path.join(fileCache, "_npx"), "not-a-dir");
    assert.deepEqual(findStaleNpxCacheTargets(tmp, fileCache), []);

    // Symlink _npx boundary rejected fail-closed
    const symHome = path.join(tmp, "sym-home");
    fs.mkdirSync(path.join(symHome, ".npm"), { recursive: true });
    fs.symlinkSync(npxRoot, path.join(symHome, ".npm", "_npx"));
    let symBoundaryErr = "";
    const rcSymBoundary = await runUpgradeCli({
      argv: ["--cache-only", "--json"],
      homeDir: symHome,
      activePackageDir: activeSrc,
      writeStdout: () => {},
      writeStderr: (s) => {
        symBoundaryErr += s;
      },
    });
    assert.equal(rcSymBoundary, 1);
    assert.match(symBoundaryErr, /SEC-PATH-01/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("REQ-110: server openWorldHint, crashed->isError, verify_live_deployment SEC-PATH-01, --version & real stdio process", async () => {
  const server = createOpsMcpServer(async (_mod, _args) => ({
    exitCode: 1,
    stdout: '{"partial":true}',
    stderr: "ETIMEDOUT",
    crashed: true,
  }));
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "v210-client", version: PACKAGE_VERSION });
  await Promise.all([server.connect(st), client.connect(ct)]);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-srv-v210-"));
  const prevRoots = process.env.OPS11X_WORKSPACE_ROOTS;
  process.env.OPS11X_WORKSPACE_ROOTS = tmp;
  try {
    const listed = await client.listTools();
    const byName = new Map(listed.tools.map((t) => [t.name, t]));
    assert.equal(byName.get("audit_live_drift")?.annotations?.openWorldHint, true);
    assert.equal(byName.get("verify_live_deployment")?.annotations?.openWorldHint, true);
    assert.equal(byName.get("inspect_infra_topology")?.annotations?.openWorldHint, false);
    assert.equal(byName.get("bootstrap_or_merge_ops")?.annotations?.openWorldHint, false);

    // Crashed engine ALWAYS returns isError=true even with stdout
    const topo = path.join(tmp, "client-topology.yaml");
    fs.writeFileSync(topo, "schema_version: '2.0'\n");
    const crashedCall = await client.callTool({
      name: "audit_infra_hardening",
      arguments: { workspace_path: tmp },
    });
    assert.equal(crashedCall.isError, true);

    // verify_live_deployment blocks traversal in observed_file_path and backup_evidence_path
    const travCall = await client.callTool({
      name: "verify_live_deployment",
      arguments: {
        workspace_path: tmp,
        topology_path: "client-topology.yaml",
        app: "a",
        expected_digest:
          "sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d",
        observed_file_path: "../../etc/passwd",
      },
    });
    assert.equal(travCall.isError, true);
    assert.match(JSON.stringify(travCall.content), /SEC-PATH-01/);

    // pathGuard uses platform delimiter and throws PathSecurityError cleanly on files & missing dirs
    assert.deepEqual(getAllowedWorkspaceRoots(tmp), [fs.realpathSync(tmp)]);
    assert.throws(() => resolveSafeWorkspaceRoot(path.join(tmp, "missing")), PathSecurityError);
    assert.throws(() => resolveSafeWorkspaceRoot(topo), PathSecurityError);
    assert.throws(() => getAllowedWorkspaceRoots(topo), PathSecurityError);

    // CLI --version
    let verOut = "";
    const rcVer = await runCli({
      argv: ["--version"],
      isTTY: true,
      writeStdout: (s) => {
        verOut += s;
      },
      startStdio: async () => {},
    });
    assert.equal(rcVer, 0);
    assert.equal(verOut.trim(), PACKAGE_VERSION);

    // Real spawned process test: node dist/src/index.js --stdio JSON-RPC initialize + tools/list
    const entryJs = path.resolve(__dirname, "..", "src", "index.js");
    const child = spawn(process.execPath, [entryJs, "--stdio"], {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, OPS11X_WORKSPACE_ROOTS: tmp },
    });
    const responses: string[] = [];
    child.stdout.setEncoding("utf-8");
    const done = new Promise<void>((resolveDone, rejectDone) => {
      let buf = "";
      const timer = setTimeout(() => {
        child.kill("SIGTERM");
        rejectDone(new Error("Real stdio MCP server timed out"));
      }, 5000);
      child.stdout.on("data", (chunk: string) => {
        buf += chunk;
        const lines = buf.split("\n");
        buf = lines.pop() ?? "";
        for (const line of lines) {
          if (line.trim()) responses.push(line.trim());
        }
        if (responses.length >= 2) {
          clearTimeout(timer);
          child.kill("SIGTERM");
          resolveDone();
        }
      });
      child.on("error", (err) => {
        clearTimeout(timer);
        rejectDone(err);
      });
    });

    const initMsg = JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "real-stdio-test", version: "1.0.0" },
      },
    });
    const listMsg = JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
      params: {},
    });
    child.stdin.write(`${initMsg}\n${listMsg}\n`);
    await done;
    const initParsed = JSON.parse(responses[0]) as { result?: { serverInfo?: { version?: string } } };
    const listParsed = JSON.parse(responses[1]) as { result?: { tools?: Array<{ name: string }> } };
    assert.equal(initParsed.result?.serverInfo?.version, PACKAGE_VERSION);
    assert.equal(listParsed.result?.tools?.length, 9);
  } finally {
    if (prevRoots === undefined) {
      delete process.env.OPS11X_WORKSPACE_ROOTS;
    } else {
      process.env.OPS11X_WORKSPACE_ROOTS = prevRoots;
    }
    await Promise.all([client.close(), server.close()]);
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
