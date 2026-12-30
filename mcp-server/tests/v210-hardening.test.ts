// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-110: v2.1.0 MCP hardening tests (IPv6 128-bit SSRF, DNS IP pinning, -P/symlink python, atomic upgrade, real stdio).

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import type { ClientRequest, IncomingMessage, RequestOptions } from "node:http";
import https, { type RequestOptions as HttpsRequestOptions } from "node:https";
import type { AddressInfo } from "node:net";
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
  pinnedHttpsStep,
  probeNpmUpdateCheck,
  PYPI_VERSION_NOT_INSTALLED,
  safeRegistryFetch,
  type PinnedDnsRecord,
  type PinnedHttpsRequestFn,
} from "../src/updateCheck";
import {
  assertSafePruneTarget,
  findStaleNpxCacheTargets,
  runUpgradeCli,
} from "../src/upgrade";

function derLen(len: number): Buffer {
  if (len < 0x80) {
    return Buffer.from([len]);
  }
  if (len < 0x100) {
    return Buffer.from([0x81, len]);
  }
  return Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function derSeq(items: readonly Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: readonly Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derOid(bytes: readonly number[]): Buffer {
  return derTag(0x06, Buffer.from(bytes));
}

function derUtcTime(date: Date): Buffer {
  const yy = String(date.getUTCFullYear() % 100).padStart(2, "0");
  const mm = String(date.getUTCMonth() + 1).padStart(2, "0");
  const dd = String(date.getUTCDate()).padStart(2, "0");
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mi = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, "ascii"));
}

function generateLoopbackSelfSignedCert(hostname: string): {
  readonly keyPem: string;
  readonly certPem: string;
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });
  const sigAlg = derSeq([derOid([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
  const name = derSeq([
    derSet([
      derSeq([derOid([0x55, 0x04, 0x03]), derTag(0x0c, Buffer.from(hostname, "utf8"))]),
    ]),
  ]);
  const now = Date.now();
  const validity = derSeq([
    derUtcTime(new Date(now - 86_400_000)),
    derUtcTime(new Date(now + 30 * 86_400_000)),
  ]);
  const spki = publicKey.export({ type: "spki", format: "der" });
  const extBasicConstraints = derSeq([
    derOid([0x55, 0x1d, 0x13]),
    derTag(0x01, Buffer.from([0xff])),
    derTag(0x04, derSeq([derTag(0x01, Buffer.from([0xff]))])),
  ]);
  const extKeyUsage = derSeq([
    derOid([0x55, 0x1d, 0x0f]),
    derTag(0x01, Buffer.from([0xff])),
    derTag(0x04, derTag(0x03, Buffer.from([0x02, 0x84]))),
  ]);
  const extSan = derSeq([
    derOid([0x55, 0x1d, 0x11]),
    derTag(0x04, derSeq([derTag(0x82, Buffer.from(hostname, "ascii"))])),
  ]);
  const extensions = derTag(0xa3, derSeq([extBasicConstraints, extKeyUsage, extSan]));
  const tbs = derSeq([
    derTag(0xa0, derTag(0x02, Buffer.from([0x02]))),
    derTag(0x02, Buffer.from([0x01])),
    sigAlg,
    name,
    validity,
    name,
    spki,
    extensions,
  ]);
  const sig = crypto.sign("sha256", tbs, privateKey);
  const certDer = derSeq([
    tbs,
    sigAlg,
    derTag(0x03, Buffer.concat([Buffer.from([0x00]), sig])),
  ]);
  const b64 = certDer.toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [b64];
  const certPem = [
    "-----BEGIN CERTIFICATE-----",
    ...lines,
    "-----END CERTIFICATE-----",
    "",
  ].join("\n");
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return { keyPem, certPem };
}

function execNodeScript(
  args: readonly string[],
  cwd: string,
  env?: NodeJS.ProcessEnv,
): Promise<{ readonly exitCode: number; readonly stdout: string; readonly stderr: string }> {
  return new Promise((resolvePromise) => {
    execFile(
      process.execPath,
      [...args],
      { cwd, env: env ?? process.env, encoding: "utf-8", timeout: 10_000 },
      (error, stdout, stderr) => {
        if (!error) {
          resolvePromise({ exitCode: 0, stdout, stderr });
          return;
        }
        const code = typeof error.code === "number" ? error.code : 1;
        resolvePromise({ exitCode: code, stdout, stderr });
      },
    );
  });
}

test("REQ-110 / A2-06 / R2B-M05: 128-bit IPv6 SSRF allowlist blocks non-global, RFC2765, Teredo server/client, zone IDs", () => {
  const blocked = [
    "::",
    "::1",
    "0:0:0:0:0:0:0:1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:a9fe:a9fe",
    "::ffff:0:127.0.0.1",
    "::ffff:0:169.254.169.254",
    "::ffff:0:104.16.25.34",
    "::127.0.0.1",
    "::7f00:1",
    "2002:7f00:0001::1",
    "2002:0a00:0001::1",
    "2001:0000:4136:e378:8000:63bf:80ff:fffe", // Teredo inverting 0x7f000001 -> 127.0.0.1
    "2001:0000:7f00:0001::97ef:ffdd", // Teredo private server 127.0.0.1 with public client
    "2001:2::1",
    "2001:10::1",
    "2001:20::1",
    "2001:db8::1",
    "3fff::1",
    "4000::1",
    "64:ff9b::127.0.0.1",
    "64:ff9b:1::1",
    "fec0::1",
    "100::1",
    "fc00::1",
    "fe80::1%eth0",
    "2606:4700:4700::1111%eth0",
    "ff02::1",
    "2001::db8::1",
    "1:2:3:4:5:6:7",
    "zzzz::1",
    "not-an-ip",
  ];
  for (const ip of blocked) {
    assert.equal(isBlockedNonPublicIp(ip), true, `Expected IP to be blocked: ${ip}`);
  }
  const allowed = [
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
    "::ffff:104.16.25.34",
    "2001:0000:4136:e378:8000:63bf:97ef:ffdd",
    "2002:6810:1922::1",
    "3fff:1000::1",
    "2001:2:1::1",
    "104.16.25.34",
  ];
  for (const ip of allowed) {
    assert.equal(isBlockedNonPublicIp(ip), false, `Expected IP to be allowed: ${ip}`);
  }
});

test("REQ-110: safeRegistryFetch pins resolved DNS IP on https.request and handles size/timeout/redirect/error", async () => {
  let capturedLookupIp = "";
  let capturedLookupFamily = 0;
  let capturedAllRecords: readonly PinnedDnsRecord[] = [];
  let capturedServername = "";
  let capturedAgent: unknown = "unset";
  let capturedSignal: unknown = null;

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
    const rawOpts = opts as Record<string, unknown>;
    capturedServername = String(rawOpts.servername ?? "");
    capturedAgent = rawOpts.agent;
    capturedSignal = rawOpts.signal;
    const lookupFn = rawOpts.lookup as (
      h: string,
      o: unknown,
      lcb: (err: Error | null, addr: string | readonly PinnedDnsRecord[], fam?: number) => void,
    ) => void;
    lookupFn("registry.npmjs.org", { all: true }, (_e, addrs) => {
      capturedAllRecords = Array.isArray(addrs) ? addrs : [];
      lookupFn("registry.npmjs.org", {}, (_e2, addr, fam) => {
        capturedLookupIp = typeof addr === "string" ? addr : "";
        capturedLookupFamily = fam ?? 0;
        const res = Object.assign(new EventEmitter(), {
          statusCode: 200,
          headers: { "content-length": "20" },
          resume() {},
          destroy() {},
        });
        cb(res as unknown as IncomingMessage);
        res.emit("data", Buffer.from('{"version":"2.1.0"}'));
        res.emit("end");
        res.emit("close");
      });
    });
  });

  const ok = await safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
    dnsLookupFn: async () => [
      { address: "104.16.25.34", family: 4 },
      { address: "2606:4700:4700::1111", family: 6 },
    ],
    httpsRequestFn: okReq,
  });
  assert.equal(ok.status, 200);
  assert.equal(capturedLookupIp, "104.16.25.34");
  assert.equal(capturedLookupFamily, 4);
  assert.deepEqual(capturedAllRecords, [
    { address: "104.16.25.34", family: 4 },
    { address: "2606:4700:4700::1111", family: 6 },
  ]);
  assert.equal(capturedServername, "registry.npmjs.org");
  assert.equal(capturedAgent, false);
  assert.ok(capturedSignal instanceof AbortSignal);

  // Mixed public + private DNS response MUST be rejected fail-closed
  await assert.rejects(
    safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
      dnsLookupFn: async () => [
        { address: "104.16.25.34", family: 4 },
        { address: "127.0.0.1", family: 4 },
      ],
      httpsRequestFn: okReq,
    }),
    /SSRF_BLOCKED/,
  );

  // Empty pinnedRecords rejected fail-closed
  await assert.rejects(
    pinnedHttpsStep({
      url: assertAllowedNpmRegistryUrl(),
      pinnedRecords: [],
      timeoutMs: 1000,
      maxBytes: 1024,
      requestFn: okReq,
    }),
    /SSRF_BLOCKED/,
  );

  // Premature res close without end rejects cleanly (also exercises non-positive timeout clamp)
  const prematureCloseReq = makeMockHttps((_opts, cb) => {
    const res = Object.assign(new EventEmitter(), {
      statusCode: 200,
      headers: {},
      resume() {},
      destroy() {},
    });
    cb(res as unknown as IncomingMessage);
    res.emit("close");
  });
  await assert.rejects(
    safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
      timeoutMs: -10,
      dnsLookupFn: async () => [{ address: "104.16.25.34" }],
      httpsRequestFn: prematureCloseReq,
    }),
    /closed prematurely/,
  );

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

    // Secret redaction covers glrt-, AIza (35 chars), npm_, hf_, DB URI, HTTP(S)/SFTP userinfo, and PEM keys (A2-11)
    const httpsCred = ["https://", "ciuser", ":", "fakeHttpsPass99", "@registry.internal/app"].join("");
    const httpCred = ["http://", "opsuser", ":", "fakeHttpPass99", "@proxy.internal:8080/api"].join("");
    const sftpCred = ["sftp://", "bakuser", ":", "fakeSftpPass99", "@backup.internal/acme"].join("");
    const pemBegin = ["-----BEGIN", "RSA PRIVATE KEY-----"].join(" ");
    const pemEnd = ["-----END", "RSA PRIVATE KEY-----"].join(" ");
    const syntheticPem = `${pemBegin}\nSYNTHETIC_PEM_BODY_NOT_REAL_999\n${pemEnd}`;
    const barePem = ["-----BEGIN", "OPENSSH PRIVATE KEY-----"].join(" ");
    const safeRegistryUrl = "https://registry.npmjs.org/@sinfallas/mcp-ops-11x/latest";
    const redacted = sanitizeEngineStderr(
      [
        "glrt-abcdef12345678 AIzaSyD12345678901234567890123456789012 npm_12345678901234567890 postgres://u:supersecret@db/x", // qa-secret-fixture-ok
        httpsCred,
        httpCred,
        sftpCred,
        syntheticPem,
        `truncated ${barePem} tail`,
        safeRegistryUrl,
      ].join("\n"),
    );
    assert.equal(redacted.includes("glrt-"), false);
    assert.equal(redacted.includes("AIza"), false);
    assert.equal(redacted.includes("npm_"), false);
    assert.equal(redacted.includes("supersecret"), false);
    assert.equal(redacted.includes("fakeHttpsPass99"), false);
    assert.equal(redacted.includes("fakeHttpPass99"), false);
    assert.equal(redacted.includes("fakeSftpPass99"), false);
    assert.equal(redacted.includes("SYNTHETIC_PEM_BODY_NOT_REAL_999"), false);
    assert.equal(redacted.includes("PRIVATE KEY-----"), false);
    assert.equal(redacted.includes(safeRegistryUrl), true);

    // updateCheck redactErrorText redacts URL userinfo credentials without corrupting public URLs (A2-11)
    const npmUrlCredErr = await probeNpmUpdateCheck({
      offline: false,
      dnsLookupFn: async () => [{ address: "104.16.25.34" }],
      fetchFn: async () => {
        throw new Error(`proxy error via ${httpsCred} fetching ${safeRegistryUrl}`);
      },
    });
    assert.equal(npmUrlCredErr.status, "error");
    assert.equal(npmUrlCredErr.error?.includes("fakeHttpsPass99"), false);
    assert.equal(npmUrlCredErr.error?.includes("ciuser"), false);
    assert.equal(npmUrlCredErr.error?.includes("https://[REDACTED]@registry.internal/app"), true);
    assert.equal(npmUrlCredErr.error?.includes(safeRegistryUrl), true);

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
    const degReport = JSON.parse(degOut) as {
      status: string;
      update_check: {
        pypi: { current_version: string };
        version_drift_local: boolean;
      };
    };
    assert.equal(degReport.status, "DEGRADED");
    assert.equal(degReport.update_check.pypi.current_version, PYPI_VERSION_NOT_INSTALLED);
    assert.equal(degReport.update_check.version_drift_local, true);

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

    // A2-07 / R2B-M06: symlinked HOME still self-excludes active _npx entry via realpath canonicalization
    const realHome = path.join(tmp, "real-home");
    const linkHome = path.join(tmp, "link-home");
    const realNpxRoot = path.join(realHome, ".npm", "_npx");
    const realActiveHash = path.join(realNpxRoot, "sym-active-111");
    const realStaleHash = path.join(realNpxRoot, "sym-stale-222");
    for (const dir of [realActiveHash, realStaleHash]) {
      fs.mkdirSync(
        path.join(dir, "node_modules", "@sinfallas", "mcp-ops-11x", "dist", "src"),
        { recursive: true },
      );
      fs.writeFileSync(
        path.join(dir, "package.json"),
        JSON.stringify({ dependencies: { "@sinfallas/mcp-ops-11x": "2.1.0" } }),
      );
    }
    fs.symlinkSync(realHome, linkHome);
    const realActiveSrc = path.join(
      realActiveHash,
      "node_modules",
      "@sinfallas",
      "mcp-ops-11x",
      "dist",
      "src",
    );
    const symHomeTargets = findStaleNpxCacheTargets(linkHome, undefined, realActiveSrc);
    assert.deepEqual(symHomeTargets, [path.join(linkHome, ".npm", "_npx", "sym-stale-222")]);
    // Non-existent activeDir falls back cleanly to path.resolve
    const fallbackTargets = findStaleNpxCacheTargets(
      linkHome,
      undefined,
      path.join(tmp, "nonexistent-active-dir"),
    );
    assert.equal(fallbackTargets.length, 2);
    let symHomeUpgOut = "";
    const rcSymHomeUpg = await runUpgradeCli({
      argv: ["--cache-only", "--json"],
      env: {},
      homeDir: linkHome,
      activePackageDir: realActiveSrc,
      writeStdout: (s) => {
        symHomeUpgOut += s;
      },
      writeStderr: () => {},
    });
    assert.equal(rcSymHomeUpg, 0);
    assert.equal(JSON.parse(symHomeUpgOut).removed_paths.length, 1);
    assert.equal(fs.existsSync(realActiveHash), true);
    assert.equal(fs.existsSync(realStaleHash), false);

    // A2-07 / R2B-M06: dangling symlink boundary & parent boundary caught fail-closed (lstatSync without existsSync gate)
    const danglingHome = path.join(tmp, "dangling-home");
    fs.mkdirSync(path.join(danglingHome, ".npm"), { recursive: true });
    const danglingBoundary = path.join(danglingHome, ".npm", "_npx");
    fs.symlinkSync(path.join(tmp, "nonexistent-npx-target"), danglingBoundary);
    assert.throws(
      () => assertSafePruneTarget(danglingBoundary, path.join(danglingBoundary, "hash-a")),
      /SEC-PATH-01/,
    );
    const danglingParentHome = path.join(tmp, "dangling-parent-home");
    fs.mkdirSync(danglingParentHome, { recursive: true });
    fs.symlinkSync(
      path.join(tmp, "nonexistent-npm-parent"),
      path.join(danglingParentHome, ".npm"),
    );
    const danglingParentBoundary = path.join(danglingParentHome, ".npm", "_npx");
    assert.throws(
      () =>
        assertSafePruneTarget(
          danglingParentBoundary,
          path.join(danglingParentBoundary, "hash-a"),
        ),
      /SEC-PATH-01/,
    );
    // Missing boundary hits ENOENT branch cleanly; non-directory parent rethrows ENOTDIR
    assert.throws(
      () => assertSafePruneTarget(path.join(tmp, "no-such-npm", "_npx"), tmp),
      /SEC-PATH-01/,
    );
    const regularFile = path.join(tmp, "not-a-dir-file");
    fs.writeFileSync(regularFile, "file");
    assert.throws(
      () =>
        assertSafePruneTarget(
          path.join(regularFile, "_npx"),
          path.join(regularFile, "_npx", "hash-a"),
        ),
      /ENOTDIR/,
    );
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

test("A2-05 / A2-01: real offline loopback HTTPS/TLS socket proof for pinnedHttpsStep under Node autoSelectFamily", async () => {
  const { keyPem, certPem } = generateLoopbackSelfSignedCert("registry.npmjs.org");
  const activeTimers = new Set<ReturnType<typeof setInterval>>();

  const server = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
    res.on("error", () => {});
    if (req.url === "/ok") {
      const payload = JSON.stringify({ version: PACKAGE_VERSION });
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(Buffer.byteLength(payload)),
      });
      res.end(payload);
      return;
    }
    if (req.url === "/oversized-header") {
      const body = "a".repeat(512);
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": String(body.length),
      });
      res.end(body);
      return;
    }
    if (req.url === "/oversized-stream") {
      res.writeHead(200, { "content-type": "application/json" });
      res.write("b".repeat(128));
      res.end("c".repeat(128));
      return;
    }
    if (req.url === "/trickle") {
      res.writeHead(200, { "content-type": "application/json" });
      res.write("{");
      const timer = setInterval(() => {
        if (!res.destroyed) {
          res.write(" ");
        }
      }, 35);
      activeTimers.add(timer);
      const cleanup = (): void => {
        clearInterval(timer);
        activeTimers.delete(timer);
      };
      req.on("close", cleanup);
      res.on("close", cleanup);
      return;
    }
    if (req.url === "/premature-close") {
      res.writeHead(200, {
        "content-type": "application/json",
        "content-length": "500",
      });
      res.write('{"partial":', () => {
        res.socket?.destroy();
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });

  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", () => resolveListen());
  });

  const addr = server.address() as AddressInfo;
  const base = `https://registry.npmjs.org:${addr.port}`;
  const capturedOpts: HttpsRequestOptions[] = [];
  const realLoopbackRequest: PinnedHttpsRequestFn = ((
    opts: HttpsRequestOptions,
    cb?: (res: IncomingMessage) => void,
  ) => {
    capturedOpts.push(opts);
    return https.request({ ...opts, ca: certPem }, cb);
  }) as unknown as PinnedHttpsRequestFn;

  try {
    // 1. Successful real TLS 1.3 / HTTPS response under Node's default autoSelectFamily: true
    const okRes = await pinnedHttpsStep({
      url: new URL(`${base}/ok`),
      pinnedRecords: [{ address: "127.0.0.1", family: 4 }],
      timeoutMs: 3_000,
      maxBytes: 1024,
      requestFn: realLoopbackRequest,
    });
    assert.equal(okRes.status, 200);
    assert.deepEqual(JSON.parse(okRes.body), { version: PACKAGE_VERSION });
    assert.equal(capturedOpts[0]?.agent, false);
    assert.equal(capturedOpts[0]?.rejectUnauthorized, true);
    assert.equal(capturedOpts[0]?.servername, "registry.npmjs.org");
    assert.equal(
      (capturedOpts[0] as Record<string, unknown> | undefined)?.autoSelectFamily,
      undefined,
    );
    assert.ok(capturedOpts[0]?.signal instanceof AbortSignal);

    // 2. Real dual-stack fallback (::1 refused/unavailable -> falls back to 127.0.0.1 via lookup({ all: true }))
    const dualStackRes = await pinnedHttpsStep({
      url: new URL(`${base}/ok`),
      pinnedRecords: [
        { address: "::1", family: 6 },
        { address: "127.0.0.1", family: 4 },
      ],
      timeoutMs: 3_000,
      maxBytes: 1024,
      requestFn: realLoopbackRequest,
    });
    assert.equal(dualStackRes.status, 200);
    assert.deepEqual(JSON.parse(dualStackRes.body), { version: PACKAGE_VERSION });

    // 3. Size-limit rejection (Content-Length header & streaming chunked body)
    await assert.rejects(
      pinnedHttpsStep({
        url: new URL(`${base}/oversized-header`),
        pinnedRecords: [{ address: "127.0.0.1", family: 4 }],
        timeoutMs: 3_000,
        maxBytes: 64,
        requestFn: realLoopbackRequest,
      }),
      /RESPONSE_TOO_LARGE/,
    );
    await assert.rejects(
      pinnedHttpsStep({
        url: new URL(`${base}/oversized-stream`),
        pinnedRecords: [{ address: "127.0.0.1", family: 4 }],
        timeoutMs: 3_000,
        maxBytes: 64,
        requestFn: realLoopbackRequest,
      }),
      /RESPONSE_TOO_LARGE/,
    );

    // 4. Wall-clock timeout rejection via AbortSignal.timeout against a continuous trickle server
    const startedAt = Date.now();
    await assert.rejects(
      pinnedHttpsStep({
        url: new URL(`${base}/trickle`),
        pinnedRecords: [{ address: "127.0.0.1", family: 4 }],
        timeoutMs: 160,
        maxBytes: 4096,
        requestFn: realLoopbackRequest,
      }),
      /abort|timed out|timeout/i,
    );
    assert.ok(Date.now() - startedAt < 2_000, "wall-clock timeout took too long");

    // 5. Premature TLS socket close before full Content-Length / end rejects cleanly
    await assert.rejects(
      pinnedHttpsStep({
        url: new URL(`${base}/premature-close`),
        pinnedRecords: [{ address: "127.0.0.1", family: 4 }],
        timeoutMs: 3_000,
        maxBytes: 4096,
        requestFn: realLoopbackRequest,
      }),
      /closed prematurely|aborted|ECONNRESET|socket hang up/i,
    );
  } finally {
    for (const timer of activeTimers) {
      clearInterval(timer);
    }
    activeTimers.clear();
    server.closeAllConnections();
    await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
  }
});

test("A2-03 / A2-05 / A2-09: scripts/lint-mcp-ts.mjs succeeds from both cwds and catches AST security violations", async () => {
  const repoRoot = path.resolve(__dirname, "..", "..", "..");
  const mcpServerDir = path.join(repoRoot, "mcp-server");
  const tmpBadDir = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-lint-ts-"));
  try {
    const fromRoot = await execNodeScript(["scripts/lint-mcp-ts.mjs"], repoRoot);
    assert.equal(fromRoot.exitCode, 0, fromRoot.stderr);
    assert.match(fromRoot.stdout, /lint-mcp-ts: PASS \(\d+ TypeScript files checked\)/);

    const fromMcpDir = await execNodeScript(["../scripts/lint-mcp-ts.mjs"], mcpServerDir);
    assert.equal(fromMcpDir.exitCode, 0, fromMcpDir.stderr);
    assert.match(fromMcpDir.stdout, /lint-mcp-ts: PASS \(\d+ TypeScript files checked\)/);

    const negativeCases: ReadonlyArray<{
      readonly name: string;
      readonly code: string;
      readonly expectedRule: RegExp;
    }> = [
      {
        name: "explicit-any",
        code: "export const x: any = 1;\n",
        expectedRule: /\[no-explicit-any\]/,
      },
      {
        name: "exec-file-sync-call",
        code: 'declare function execFileSync(c: string): void;\nexecFileSync("id");\n',
        expectedRule: /\[no-shell-or-eval\]/,
      },
      {
        name: "member-exec-file-sync-call",
        code: 'declare const cp: { execFileSync(c: string): void };\ncp.execFileSync("id");\n',
        expectedRule: /\[no-shell-or-eval\]/,
      },
      {
        name: "import-exec-node",
        code: 'import { exec } from "node:child_process";\nexport const fn = exec;\n',
        expectedRule: /\[no-forbidden-child-process-import\]/,
      },
      {
        name: "import-exec-sync-aliased",
        code: 'import { execSync as runSync } from "child_process";\nexport const fn = runSync;\n',
        expectedRule: /\[no-forbidden-child-process-import\]/,
      },
      {
        name: "import-spawn-sync",
        code: 'import { spawnSync } from "node:child_process";\nexport const fn = spawnSync;\n',
        expectedRule: /\[no-forbidden-child-process-import\]/,
      },
      {
        name: "import-exec-file-sync",
        code: 'import { execFileSync } from "child_process";\nexport const fn = execFileSync;\n',
        expectedRule: /\[no-forbidden-child-process-import\]/,
      },
      {
        name: "exec-file-shell-true",
        code: 'import { execFile } from "node:child_process";\nexecFile("echo", ["ok"], { shell: true });\n',
        expectedRule: /\[no-shell-option\]/,
      },
      {
        name: "spawn-shell-string",
        code: 'import { spawn } from "node:child_process";\nspawn("echo", ["ok"], { shell: "/bin/sh" });\n',
        expectedRule: /\[no-shell-option\]/,
      },
      {
        name: "spawn-shell-shorthand",
        code: 'import { spawn } from "node:child_process";\nconst shell = true;\nspawn("echo", ["ok"], { shell });\n',
        expectedRule: /\[no-shell-option\]/,
      },
    ];

    for (const tc of negativeCases) {
      const caseDir = path.join(tmpBadDir, tc.name);
      fs.mkdirSync(caseDir, { recursive: true });
      fs.writeFileSync(path.join(caseDir, "sample.ts"), tc.code);
      const res = await execNodeScript(["scripts/lint-mcp-ts.mjs", caseDir], repoRoot);
      assert.equal(res.exitCode, 1, `Expected exit 1 for ${tc.name}, got ${res.exitCode}`);
      assert.match(res.stderr, tc.expectedRule, `Expected ${tc.expectedRule} for ${tc.name}`);
    }

    // Positive control: execFile with explicit shell: false passes cleanly
    const cleanDir = path.join(tmpBadDir, "safe-shell-false");
    fs.mkdirSync(cleanDir, { recursive: true });
    fs.writeFileSync(
      path.join(cleanDir, "safe.ts"),
      'import { execFile } from "node:child_process";\nexecFile("echo", ["ok"], { shell: false });\n',
    );
    const safeRes = await execNodeScript(["scripts/lint-mcp-ts.mjs", cleanDir], repoRoot);
    assert.equal(safeRes.exitCode, 0, safeRes.stderr);
  } finally {
    fs.rmSync(tmpBadDir, { recursive: true, force: true });
  }
});

test("A2-13: real dist/src/index.js CLI subprocess proofs (--version, --json, doctor --offline --json, upgrade --cache-only --dry-run --json)", async () => {
  const mcpServerDir = path.resolve(__dirname, "..", "..");
  const entryJs = path.resolve(__dirname, "..", "src", "index.js");
  const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-cli-subproc-"));
  const tmpCache = path.join(tmpHome, "npm-cache");
  fs.mkdirSync(tmpCache, { recursive: true });
  const isolatedEnv: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: tmpHome,
    npm_config_cache: tmpCache,
    NPM_CONFIG_CACHE: tmpCache,
  };

  try {
    // 1. --version
    const verRes = await execNodeScript([entryJs, "--version"], mcpServerDir, isolatedEnv);
    assert.equal(verRes.exitCode, 0, verRes.stderr);
    assert.equal(verRes.stderr, "");
    assert.equal(verRes.stdout.trim(), PACKAGE_VERSION);

    // 2. --json
    const jsonRes = await execNodeScript([entryJs, "--json"], mcpServerDir, isolatedEnv);
    assert.equal(jsonRes.exitCode, 0, jsonRes.stderr);
    assert.equal(jsonRes.stderr, "");
    const catalog = JSON.parse(jsonRes.stdout) as {
      status: string;
      exit_code: number;
      diagnostic_code: string;
      version: string;
      tools_count: number;
      tools: string[];
    };
    assert.equal(catalog.status, "PASS");
    assert.equal(catalog.exit_code, 0);
    assert.equal(catalog.diagnostic_code, "OPS-MCP-000");
    assert.equal(catalog.version, PACKAGE_VERSION);
    assert.equal(catalog.tools_count, 9);
    assert.equal(catalog.tools.length, 9);

    // 3. doctor --offline --json
    const docRes = await execNodeScript(
      [entryJs, "doctor", "--offline", "--json"],
      mcpServerDir,
      isolatedEnv,
    );
    assert.equal(docRes.exitCode, 0, docRes.stderr);
    assert.equal(docRes.stderr, "");
    const docReport = JSON.parse(docRes.stdout) as {
      command: string;
      status: string;
      exit_code: number;
      offline: boolean;
      live: boolean;
      npx_cache_entries: number;
      update_check: {
        npm: { status: string };
        pypi: { status: string };
      };
    };
    assert.equal(docReport.command, "mcp-ops-11x doctor");
    assert.equal(docReport.exit_code, 0);
    assert.equal(docReport.offline, true);
    assert.equal(docReport.live, false);
    assert.equal(docReport.npx_cache_entries, 0);
    assert.equal(docReport.update_check.npm.status, "skipped_offline");
    assert.equal(docReport.update_check.pypi.status, "skipped_offline");

    // 4. upgrade --cache-only --dry-run --json against isolated seeded _npx cache
    const seededHash = path.join(tmpCache, "_npx", "cli-e2e-stale");
    fs.mkdirSync(
      path.join(seededHash, "node_modules", "@sinfallas", "mcp-ops-11x"),
      { recursive: true },
    );
    fs.writeFileSync(
      path.join(seededHash, "package.json"),
      JSON.stringify({ dependencies: { "@sinfallas/mcp-ops-11x": "2.0.0" } }),
    );
    const upgRes = await execNodeScript(
      [entryJs, "upgrade", "--cache-only", "--dry-run", "--json"],
      mcpServerDir,
      isolatedEnv,
    );
    assert.equal(upgRes.exitCode, 0, upgRes.stderr);
    assert.equal(upgRes.stderr, "");
    const upgReport = JSON.parse(upgRes.stdout) as {
      command: string;
      status: string;
      exit_code: number;
      dry_run: boolean;
      cache_only: boolean;
      offline: boolean;
      targeted_paths: string[];
      removed_paths: string[];
      update_check: {
        npm: { status: string };
        pypi: { status: string };
      };
    };
    assert.equal(upgReport.command, "mcp-ops-11x upgrade");
    assert.equal(upgReport.status, "PASS");
    assert.equal(upgReport.exit_code, 0);
    assert.equal(upgReport.dry_run, true);
    assert.equal(upgReport.cache_only, true);
    assert.equal(upgReport.offline, true);
    assert.deepEqual(upgReport.targeted_paths, [seededHash]);
    assert.deepEqual(upgReport.removed_paths, []);
    assert.equal(upgReport.update_check.npm.status, "skipped_offline");
    assert.equal(upgReport.update_check.pypi.status, "skipped_offline");
    assert.equal(fs.existsSync(seededHash), true);
  } finally {
    fs.rmSync(tmpHome, { recursive: true, force: true });
  }
});
