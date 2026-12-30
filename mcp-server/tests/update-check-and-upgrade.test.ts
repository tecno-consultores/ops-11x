// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-092, REQ-093, REQ-094: SSRF-guarded dual npm+PyPI update check, doctor --live, and assisted upgrade.

import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it } from "node:test";
import { runCli } from "../src/index";
import {
  MAX_NPM_REGISTRY_BYTES,
  MAX_PYPI_REGISTRY_BYTES,
  NPM_PACKAGE_LATEST_URL,
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PYPI_PACKAGE_JSON_URL,
  PYPI_VERSION_NOT_INSTALLED,
  PYPI_VERSION_UNKNOWN,
  assertAllowedNpmRegistryUrl,
  assertAllowedPypiUrl,
  isBlockedNonPublicIp,
  isNewerSemver,
  isOfflineEnv,
  parseStrictSemver,
  probeDualUpdateCheck,
  probeNpmUpdateCheck,
  probePypiUpdateCheck,
  safeRegistryFetch,
} from "../src/updateCheck";
import {
  assertSafePruneTarget,
  findStaleNpxCacheTargets,
  resolveDetectedPypiVersion,
  resolveNpxRoot,
  runUpgradeCli,
} from "../src/upgrade";
import { runDoctorCli } from "../src/doctor";

const PUBLIC_DNS = async () => [{ address: "104.16.25.34" }];
const PRIVATE_DNS = async () => [{ address: "127.0.0.1" }];

describe("REQ-092..REQ-093: SSRF allowlists, IPv4/IPv6 guard, and SemVer helpers", () => {
  it("REQ-092 validates exact npm and PyPI HTTPS URLs and rejects SSRF bypass attempts", () => {
    assert.equal(assertAllowedNpmRegistryUrl().toString(), NPM_PACKAGE_LATEST_URL);
    assert.equal(assertAllowedPypiUrl().toString(), PYPI_PACKAGE_JSON_URL);

    const badNpm = [
      "",
      "http://registry.npmjs.org/@sinfallas/mcp-ops-11x/latest",
      "https://registry.npmjs.org:8443/@sinfallas/mcp-ops-11x/latest",
      "https://u:p@registry.npmjs.org/@sinfallas/mcp-ops-11x/latest",
      "https://evil.example/@sinfallas/mcp-ops-11x/latest",
      "https://registry.npmjs.org/@sinfallas/other/latest",
      "https://registry.npmjs.org/@sinfallas/mcp-ops-11x/latest?x=1",
      "https://registry.npmjs.org/@sinfallas/mcp-ops-11x/latest#h",
      "https://registry.npmjs.org/@sinfallas/mcp-ops-11x/../x/latest",
      "https://registry.npmjs.org/%2e%2e/latest",
      "https://registry.npmjs.org/%E0%A4%A/latest",
      "https://104.16.25.34/@sinfallas/mcp-ops-11x/latest",
      "not a url",
      "https://registry.npmjs.org\\@sinfallas/mcp-ops-11x/latest",
    ];
    for (const candidate of badNpm) {
      assert.throws(() => assertAllowedNpmRegistryUrl(candidate), /SSRF_BLOCKED/);
    }

    const badPypi = [
      "http://pypi.org/pypi/ops-11x/json",
      "https://pypi.org/pypi/other/json",
      "https://pypi.org/pypi/ops-11x/json?x=1",
      "https://pypi.org/pypi/ops-11x/json#h",
      "https://evil.example/pypi/ops-11x/json",
    ];
    for (const candidate of badPypi) {
      assert.throws(() => assertAllowedPypiUrl(candidate), /SSRF_BLOCKED/);
    }
  });

  it("REQ-092 blocks private/reserved IPv4, IPv6, and malformed IP strings", () => {
    for (const blocked of [
      "127.0.0.1",
      "10.0.0.1",
      "169.254.169.254",
      "172.16.0.1",
      "192.168.1.1",
      "100.64.0.1",
      "::1",
      "::",
      "::ffff:127.0.0.1",
      "fc00::1",
      "fd12::1",
      "fe80::1%eth0",
      "ff02::1",
      "64:ff9b::1",
      "2001:db8::1",
      "not-an-ip",
    ]) {
      assert.equal(isBlockedNonPublicIp(blocked), true, `expected blocked: ${blocked}`);
    }
    for (const allowed of ["104.16.25.34", "151.101.0.223", "2606:4700:4700::1111"]) {
      assert.equal(isBlockedNonPublicIp(allowed), false, `expected allowed: ${allowed}`);
    }
  });

  it("REQ-092 parses strict SemVer and compares numerically", () => {
    assert.deepEqual(parseStrictSemver("1.1.2"), [1, 1, 2]);
    assert.equal(parseStrictSemver("v1.1.2"), null);
    assert.equal(parseStrictSemver("01.1.2"), null);
    assert.equal(parseStrictSemver("1.1.2-rc.1"), null);
    assert.equal(isNewerSemver("1.10.0", "1.2.0"), true);
    assert.equal(isNewerSemver("2.0.0", "1.9.9"), true);
    assert.equal(isNewerSemver("1.1.3", "1.1.2"), true);
    assert.equal(isNewerSemver("1.1.2", "1.1.2"), false);
    assert.equal(isNewerSemver("1.0.0", "1.1.2"), false);
    assert.equal(isNewerSemver("bad", "1.1.2"), false);
  });

  it("REQ-093 respects OPS11X_OFFLINE and QA_OFFLINE environment flags", () => {
    assert.equal(isOfflineEnv({ OPS11X_OFFLINE: "true" }), true);
    assert.equal(isOfflineEnv({ OPS11X_OFFLINE: "1" }), true);
    assert.equal(isOfflineEnv({ QA_OFFLINE: "1" }), true);
    assert.equal(isOfflineEnv({ QA_OFFLINE: "true" }), true);
    assert.equal(isOfflineEnv({}), false);
  });
});

describe("REQ-092..REQ-093: safeRegistryFetch, probeNpmUpdateCheck, probePypiUpdateCheck, doctor", () => {
  it("REQ-093 skips network/DNS when offline and handles valid/invalid npm & PyPI responses fail-soft", async () => {
    let calls = 0;
    const offlineDual = await probeDualUpdateCheck({
      offline: true,
      npmCurrentVersion: "1.1.2",
      pypiCurrentVersion: "1.1.0",
      npmFetchFn: async () => {
        calls += 1;
        return new Response("{}", { status: 200 });
      },
      pypiFetchFn: async () => {
        calls += 1;
        return new Response("{}", { status: 200 });
      },
    });
    assert.equal(calls, 0);
    assert.equal(offlineDual.npm.status, "skipped_offline");
    assert.equal(offlineDual.pypi.status, "skipped_offline");
    assert.equal(offlineDual.any_update_available, false);
    assert.equal(offlineDual.version_drift_local, true);

    const onlineDual = await probeDualUpdateCheck({
      offline: false,
      npmCurrentVersion: "1.1.2",
      pypiCurrentVersion: "1.1.2",
      npmDnsLookupFn: PUBLIC_DNS,
      npmFetchFn: async () =>
        new Response(JSON.stringify({ version: "1.2.0" }), { status: 200 }),
      pypiDnsLookupFn: PUBLIC_DNS,
      pypiFetchFn: async () =>
        new Response(JSON.stringify({ info: { version: "1.1.2" } }), { status: 200 }),
    });
    assert.equal(onlineDual.npm.status, "update_available");
    assert.equal(onlineDual.npm.latest_version, "1.2.0");
    assert.equal(onlineDual.pypi.status, "up_to_date");
    assert.equal(onlineDual.any_update_available, true);
    assert.equal(onlineDual.version_drift_local, false);

    // Valid allowlisted redirect followed once
    let redirectHop = 0;
    const redirected = await safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
      dnsLookupFn: PUBLIC_DNS,
      allowedRedirectValidator: assertAllowedNpmRegistryUrl,
      fetchFn: async () => {
        redirectHop += 1;
        if (redirectHop === 1) {
          return new Response(null, {
            status: 302,
            headers: { location: NPM_PACKAGE_LATEST_URL },
          });
        }
        return new Response(JSON.stringify({ version: "1.1.2" }), { status: 200 });
      },
    });
    assert.equal(redirected.status, 200);
    assert.equal(redirectHop, 2);

    // Empty body response
    const emptyBody = await safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(null, { status: 204 }),
    });
    assert.equal(emptyBody.body, "");

    // Error paths: non-200, malformed JSON, null JSON, bad SemVer, oversized Content-Length & stream, private DNS, bad redirect, redacted secrets
    const npmNon200 = await probeNpmUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response("bad", { status: 502 }),
    });
    assert.equal(npmNon200.status, "error");

    const npmBadJson = await probeNpmUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response("{broken", { status: 200 }),
    });
    assert.equal(npmBadJson.status, "error");

    const npmNullJson = await probeNpmUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response("null", { status: 200 }),
    });
    assert.equal(npmNullJson.status, "error");

    const npmOversizedHeader = await probeNpmUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response("{}", {
          status: 200,
          headers: { "content-length": String(MAX_NPM_REGISTRY_BYTES + 10) },
        }),
    });
    assert.equal(npmOversizedHeader.status, "error");

    const pypiOversizedStream = await probePypiUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            info: { version: "1.2.0" },
            pad: "x".repeat(MAX_PYPI_REGISTRY_BYTES + 64),
          }),
          { status: 200 },
        ),
    });
    assert.equal(pypiOversizedStream.status, "error");

    const pypiNon200 = await probePypiUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response("err", { status: 503 }),
    });
    assert.equal(pypiNon200.status, "error");

    const pypiBadMeta = await probePypiUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(JSON.stringify({ info: null }), { status: 200 }),
    });
    assert.equal(pypiBadMeta.status, "error");

    const pypiPrivateDns = await probePypiUpdateCheck({
      offline: false,
      dnsLookupFn: PRIVATE_DNS,
      fetchFn: async () =>
        new Response(JSON.stringify({ info: { version: "1.2.0" } }), { status: 200 }),
    });
    assert.equal(pypiPrivateDns.status, "error");

    const badRedirect = await probeNpmUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(null, {
          status: 302,
          headers: { location: "https://evil.example/latest" },
        }),
    });
    assert.equal(badRedirect.status, "error");

    const excessRedirect = await probeNpmUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(null, {
          status: 301,
          headers: { location: NPM_PACKAGE_LATEST_URL },
        }),
    });
    assert.equal(excessRedirect.status, "error");

    const syntheticBearer = ["Bearer", "fake-unit-token-987654"].join(" ");
    const syntheticPypi = ["pypi", "fakeUnitToken123456"].join("-");
    const secretRedacted = await probeNpmUpdateCheck({
      offline: false,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => {
        throw `${syntheticBearer} ${syntheticPypi}`;
      },
    });
    assert.equal(secretRedacted.status, "error");
    assert.ok(!secretRedacted.error?.includes("fake-unit-token"));
    assert.ok(!secretRedacted.error?.includes("fakeUnitToken"));
  });

  it("REQ-092..REQ-094 runs doctor (offline, --live, degraded python, text/json, help/error) and upgrade (npx prune, anti-symlink, dry-run)", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-upd-cli-"));
    try {
      const customCache = path.join(tmp, "npm-cache");
      const npxRoot = resolveNpxRoot(tmp, customCache);

      // Exclusive hash dir
      const exclHash = path.join(npxRoot, "hash-excl");
      const exclPkg = path.join(exclHash, "node_modules", ...PACKAGE_NAME.split("/"));
      fs.mkdirSync(exclPkg, { recursive: true });
      fs.writeFileSync(
        path.join(exclHash, "package.json"),
        JSON.stringify({ dependencies: { [PACKAGE_NAME]: "^1.1.0" } }),
      );

      // Shared hash dir + .bin symlink
      const sharedHash = path.join(npxRoot, "hash-shared");
      const sharedPkg = path.join(sharedHash, "node_modules", ...PACKAGE_NAME.split("/"));
      const sharedBinDir = path.join(sharedHash, "node_modules", ".bin");
      fs.mkdirSync(sharedPkg, { recursive: true });
      fs.mkdirSync(sharedBinDir, { recursive: true });
      fs.writeFileSync(path.join(sharedPkg, "index.js"), "#!/usr/bin/env node\n");
      fs.symlinkSync(
        path.join(sharedPkg, "index.js"),
        path.join(sharedBinDir, "mcp-ops-11x"),
      );
      fs.writeFileSync(
        path.join(sharedHash, "package.json"),
        JSON.stringify({ dependencies: { [PACKAGE_NAME]: "^1.1.0", extra: "^1.0.0" } }),
      );

      // Corrupt package.json + missing package.json + no deps + devDeps + empty dir + file
      const corruptHash = path.join(npxRoot, "hash-corrupt");
      const corruptPkg = path.join(corruptHash, "node_modules", ...PACKAGE_NAME.split("/"));
      fs.mkdirSync(corruptPkg, { recursive: true });
      fs.writeFileSync(path.join(corruptHash, "package.json"), "{bad");
      const noPkgJsonHash = path.join(npxRoot, "hash-nopkgjson");
      fs.mkdirSync(path.join(noPkgJsonHash, "node_modules", ...PACKAGE_NAME.split("/")), {
        recursive: true,
      });
      const noDepsHash = path.join(npxRoot, "hash-nodeps");
      fs.mkdirSync(path.join(noDepsHash, "node_modules", ...PACKAGE_NAME.split("/")), {
        recursive: true,
      });
      fs.writeFileSync(path.join(noDepsHash, "package.json"), JSON.stringify({ name: "x" }));
      const devDepsHash = path.join(npxRoot, "hash-devdeps");
      fs.mkdirSync(path.join(devDepsHash, "node_modules", ...PACKAGE_NAME.split("/")), {
        recursive: true,
      });
      fs.writeFileSync(
        path.join(devDepsHash, "package.json"),
        JSON.stringify({ dependencies: { [PACKAGE_NAME]: "^1.1.0" }, devDependencies: { a: "1" } }),
      );
      fs.mkdirSync(path.join(npxRoot, "hash-empty"), { recursive: true });
      fs.writeFileSync(path.join(npxRoot, "readme.txt"), "skip");

      // Doctor offline default (zero egress)
      const docOut: string[] = [];
      const docErr: string[] = [];
      const docCode = await runCli({
        argv: ["doctor", "--json"],
        isTTY: false,
        env: { npm_config_cache: customCache },
        homeDir: tmp,
        resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: true }),
        writeStdout: (t) => docOut.push(t),
        writeStderr: (t) => docErr.push(t),
        startStdio: async () => undefined,
      });
      assert.equal(docCode, 0);
      const docJson = JSON.parse(docOut.join("")) as {
        status: string;
        npx_cache_entries: number;
        update_check: {
          npm: { status: string; current_version: string };
          pypi: { status: string; current_version: string };
          version_drift_local: boolean;
        };
      };
      assert.equal(docJson.status, "PASS");
      assert.equal(docJson.npx_cache_entries, 7);
      assert.equal(docJson.update_check.npm.status, "skipped_offline");
      assert.equal(docJson.update_check.pypi.status, "skipped_offline");
      assert.equal(docJson.update_check.pypi.current_version, PYPI_VERSION_UNKNOWN);
      assert.equal(docJson.update_check.version_drift_local, true);

      // Doctor --live with updates available + human text + degraded python runtime
      const liveText: string[] = [];
      const liveCode = await runCli({
        argv: ["doctor", "--live"],
        isTTY: false,
        env: { NPM_CONFIG_CACHE: customCache },
        homeDir: tmp,
        npmCurrentVersion: "1.1.2",
        pypiCurrentVersion: "1.1.2",
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () =>
          new Response(JSON.stringify({ version: "1.3.0" }), { status: 200 }),
        pypiDnsLookupFn: PUBLIC_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: "1.3.0" } }), { status: 200 }),
        resolvePythonFn: () => {
          throw new Error("python3 missing");
        },
        writeStdout: (t) => liveText.push(t),
        writeStderr: () => undefined,
        startStdio: async () => undefined,
      });
      assert.equal(liveCode, 0);
      assert.match(liveText.join(""), /DEGRADED/);
      assert.match(liveText.join(""), /latest=1\.3\.0/);

      // Doctor --help and unknown flag
      const docHelp: string[] = [];
      assert.equal(
        await runCli({
          argv: ["doctor", "--help"],
          isTTY: false,
          writeStdout: (t) => docHelp.push(t),
          startStdio: async () => undefined,
        }),
        0,
      );
      assert.match(docHelp.join(""), /--live/);
      assert.equal(
        await runCli({
          argv: ["doctor", "--unknown"],
          isTTY: false,
          writeStdout: () => undefined,
          writeStderr: () => undefined,
          startStdio: async () => undefined,
        }),
        2,
      );

      // Upgrade dry-run JSON
      const upgDryOut: string[] = [];
      const upgDryCode = await runCli({
        argv: ["upgrade", "--dry-run", "--json"],
        isTTY: false,
        env: { npm_config_cache: customCache },
        homeDir: tmp,
        npmCurrentVersion: "1.1.2",
        pypiCurrentVersion: "1.1.2",
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () =>
          new Response(JSON.stringify({ version: "1.4.0" }), { status: 200 }),
        pypiDnsLookupFn: PUBLIC_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: "1.4.0" } }), { status: 200 }),
        writeStdout: (t) => upgDryOut.push(t),
        startStdio: async () => undefined,
      });
      assert.equal(upgDryCode, 0);
      const upgDryJson = JSON.parse(upgDryOut.join("")) as {
        dry_run: boolean;
        targeted_paths: string[];
        removed_paths: string[];
        update_check: { any_update_available: boolean };
      };
      assert.equal(upgDryJson.dry_run, true);
      assert.equal(upgDryJson.targeted_paths.length, 7);
      assert.equal(upgDryJson.removed_paths.length, 0);
      assert.equal(upgDryJson.update_check.any_update_available, true);
      assert.equal(fs.existsSync(exclHash), true);

      // Upgrade apply text offline
      const upgApplyOut: string[] = [];
      const upgApplyCode = await runCli({
        argv: ["upgrade", "--cache-only", "--offline"],
        isTTY: false,
        env: { NPM_CONFIG_CACHE: customCache },
        homeDir: tmp,
        writeStdout: (t) => upgApplyOut.push(t),
        startStdio: async () => undefined,
      });
      assert.equal(upgApplyCode, 0);
      assert.match(upgApplyOut.join(""), /APPLIED/);
      assert.match(upgApplyOut.join(""), /uv tool upgrade ops-11x/);
      assert.equal(fs.existsSync(exclHash), false);
      assert.equal(fs.existsSync(sharedPkg), false);
      assert.equal(fs.existsSync(path.join(sharedBinDir, "mcp-ops-11x")), false);
      assert.equal(fs.existsSync(sharedHash), true);
      assert.equal(fs.existsSync(corruptPkg), false);

      // Empty root + upgrade --help + unknown flag
      assert.deepEqual(findStaleNpxCacheTargets(path.join(tmp, "none")), []);
      assert.equal(
        await runCli({
          argv: ["upgrade", "--help"],
          isTTY: false,
          writeStdout: () => undefined,
          startStdio: async () => undefined,
        }),
        0,
      );
      assert.equal(
        await runCli({
          argv: ["upgrade", "--bogus"],
          isTTY: false,
          writeStdout: () => undefined,
          writeStderr: () => undefined,
          startStdio: async () => undefined,
        }),
        2,
      );

      // Default doctor text (resolved python + offline), boundary escape, and non-Error throw
      const defaultDocOut: string[] = [];
      assert.equal(
        await runCli({
          argv: ["doctor"],
          isTTY: false,
          writeStdout: (t) => defaultDocOut.push(t),
          startStdio: async () => undefined,
        }),
        0,
      );
      assert.match(defaultDocOut.join(""), /Doctor Report \[PASS\]/);
      assert.throws(() => assertSafePruneTarget(npxRoot, tmp), /SEC-PATH-01/);
      assert.throws(() => assertSafePruneTarget(npxRoot, npxRoot), /SEC-PATH-01/);

      // Symlink escape inside _npx blocked fail-closed
      const outside = path.join(tmp, "victim");
      fs.mkdirSync(outside, { recursive: true });
      const symHash = path.join(tmp, ".npm", "_npx", "hash-sym", "node_modules", "@sinfallas");
      fs.mkdirSync(symHash, { recursive: true });
      fs.symlinkSync(outside, path.join(symHash, "mcp-ops-11x"));
      const symErr: string[] = [];
      const symCode = await runCli({
        argv: ["upgrade", "--offline"],
        isTTY: false,
        env: {},
        homeDir: tmp,
        writeStdout: () => undefined,
        writeStderr: (t) => symErr.push(t),
        startStdio: async () => undefined,
      });
      assert.equal(symCode, 1);
      assert.match(symErr.join(""), /SEC-PATH-01/);
      assert.equal(fs.existsSync(outside), true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("REQ-092..REQ-094 / A2-04 probes Python version in upgrade & never falsifies missing/unparseable PyPI version as PACKAGE_VERSION", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "ops11x-a204-"));
    try {
      // (a) Stale Python 2.0.0 vs npm 2.1.0 via runUpgradeCli (no explicit pypiCurrentVersion)
      let staleOut = "";
      const staleRc = await runUpgradeCli({
        argv: ["--dry-run", "--json"],
        env: {},
        homeDir: tmp,
        npmCurrentVersion: PACKAGE_VERSION,
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () =>
          new Response(JSON.stringify({ version: PACKAGE_VERSION }), { status: 200 }),
        pypiDnsLookupFn: PUBLIC_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: PACKAGE_VERSION } }), { status: 200 }),
        resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: false }),
        probePythonVersionFn: async () => ({ ok: true, version: "2.0.0" }),
        writeStdout: (s) => {
          staleOut += s;
        },
        writeStderr: () => {},
      });
      assert.equal(staleRc, 0);
      const staleReport = JSON.parse(staleOut) as {
        update_check: {
          npm: { status: string; current_version: string };
          pypi: { status: string; current_version: string; update_available: boolean };
          version_drift_local: boolean;
          any_update_available: boolean;
        };
      };
      assert.equal(staleReport.update_check.version_drift_local, true);
      assert.equal(staleReport.update_check.pypi.current_version, "2.0.0");
      assert.equal(staleReport.update_check.pypi.status, "update_available");
      assert.equal(staleReport.update_check.pypi.update_available, true);
      assert.equal(staleReport.update_check.npm.status, "up_to_date");
      assert.equal(staleReport.update_check.any_update_available, true);

      // (b) Missing Python engine in runUpgradeCli never reports PACKAGE_VERSION or up_to_date
      let missingUpgOut = "";
      const missingUpgRc = await runUpgradeCli({
        argv: ["--dry-run", "--json"],
        env: {},
        homeDir: tmp,
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () =>
          new Response(JSON.stringify({ version: PACKAGE_VERSION }), { status: 200 }),
        pypiDnsLookupFn: PUBLIC_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: PACKAGE_VERSION } }), { status: 200 }),
        resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: false }),
        probePythonVersionFn: async () => ({ ok: false, error: "No module named engine" }),
        writeStdout: (s) => {
          missingUpgOut += s;
        },
        writeStderr: () => {},
      });
      assert.equal(missingUpgRc, 0);
      const missingUpgReport = JSON.parse(missingUpgOut) as {
        update_check: {
          pypi: { status: string; current_version: string; latest_version?: string; update_available: boolean };
          version_drift_local: boolean;
        };
      };
      assert.equal(missingUpgReport.update_check.pypi.current_version, PYPI_VERSION_NOT_INSTALLED);
      assert.notEqual(missingUpgReport.update_check.pypi.current_version, PACKAGE_VERSION);
      assert.equal(missingUpgReport.update_check.pypi.status, "not_installed");
      assert.notEqual(missingUpgReport.update_check.pypi.status, "up_to_date");
      assert.equal(missingUpgReport.update_check.pypi.latest_version, PACKAGE_VERSION);
      assert.equal(missingUpgReport.update_check.pypi.update_available, false);
      assert.equal(missingUpgReport.update_check.version_drift_local, true);

      // (b2) Missing Python engine in probeDualUpdateCheck (undefined & empty string)
      const dualMissing = await probeDualUpdateCheck({
        offline: false,
        npmCurrentVersion: PACKAGE_VERSION,
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () =>
          new Response(JSON.stringify({ version: PACKAGE_VERSION }), { status: 200 }),
        pypiDnsLookupFn: PUBLIC_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: PACKAGE_VERSION } }), { status: 200 }),
      });
      assert.equal(dualMissing.pypi.current_version, PYPI_VERSION_NOT_INSTALLED);
      assert.equal(dualMissing.pypi.status, "not_installed");
      assert.equal(dualMissing.version_drift_local, true);

      const dualBlank = await probeDualUpdateCheck({
        offline: true,
        pypiCurrentVersion: "   ",
      });
      assert.equal(dualBlank.pypi.current_version, PYPI_VERSION_NOT_INSTALLED);
      assert.equal(dualBlank.pypi.status, "skipped_offline");
      assert.equal(dualBlank.version_drift_local, true);

      // (c) Unparseable Python version in doctor --live & upgrade reports "unknown", never "up_to_date"
      let unparsedDocOut = "";
      const unparsedDocRc = await runDoctorCli({
        argv: ["--live", "--json"],
        env: {},
        homeDir: tmp,
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () =>
          new Response(JSON.stringify({ version: PACKAGE_VERSION }), { status: 200 }),
        pypiDnsLookupFn: PUBLIC_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: PACKAGE_VERSION } }), { status: 200 }),
        resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: false }),
        probePythonVersionFn: async () => ({ ok: true, version: "2.1.0-dev+local" }),
        writeStdout: (s) => {
          unparsedDocOut += s;
        },
        writeStderr: () => {},
      });
      assert.equal(unparsedDocRc, 0);
      const unparsedDoc = JSON.parse(unparsedDocOut) as {
        update_check: {
          pypi: { status: string; current_version: string };
          version_drift_local: boolean;
        };
      };
      assert.equal(unparsedDoc.update_check.pypi.current_version, PYPI_VERSION_UNKNOWN);
      assert.equal(unparsedDoc.update_check.pypi.status, "unknown");
      assert.equal(unparsedDoc.update_check.version_drift_local, true);

      // resolveDetectedPypiVersion direct branch proof
      assert.equal(
        resolveDetectedPypiVersion("2.0.0", { resolved: false }),
        "2.0.0",
      );
      assert.equal(
        resolveDetectedPypiVersion(undefined, { resolved: false }),
        PYPI_VERSION_NOT_INSTALLED,
      );
      assert.equal(
        resolveDetectedPypiVersion(undefined, { resolved: true, engine_version: "bad" }),
        PYPI_VERSION_UNKNOWN,
      );
      assert.equal(
        resolveDetectedPypiVersion(undefined, { resolved: true, engine_version: "2.1.0" }),
        "2.1.0",
      );

      // Non-Error throw in resolvePythonFn handled cleanly
      let nonErrUpgOut = "";
      const nonErrUpgRc = await runUpgradeCli({
        argv: ["--cache-only", "--json"],
        homeDir: tmp,
        resolvePythonFn: () => {
          throw "python-string-err";
        },
        writeStdout: (s) => {
          nonErrUpgOut += s;
        },
        writeStderr: () => {},
      });
      assert.equal(nonErrUpgRc, 0);
      const nonErrReport = JSON.parse(nonErrUpgOut) as {
        update_check: { pypi: { current_version: string }; version_drift_local: boolean };
      };
      assert.equal(nonErrReport.update_check.pypi.current_version, PYPI_VERSION_NOT_INSTALLED);
      assert.equal(nonErrReport.update_check.version_drift_local, true);

      // R2B-M04: runCli forwards resolvePythonFn and probePythonVersionFn to runUpgradeCli
      let cliResolveCalled = false;
      let cliProbeCalled = false;
      let cliUpgOut = "";
      const cliUpgRc = await runCli({
        argv: ["upgrade", "--dry-run", "--json"],
        isTTY: false,
        env: {},
        homeDir: tmp,
        npmCurrentVersion: PACKAGE_VERSION,
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () =>
          new Response(JSON.stringify({ version: PACKAGE_VERSION }), { status: 200 }),
        pypiDnsLookupFn: PUBLIC_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: PACKAGE_VERSION } }), { status: 200 }),
        resolvePythonFn: () => {
          cliResolveCalled = true;
          return { pythonBin: "/usr/bin/python3", useRepoPythonPath: false };
        },
        probePythonVersionFn: async () => {
          cliProbeCalled = true;
          return { ok: true, version: "2.0.0" };
        },
        writeStdout: (s) => {
          cliUpgOut += s;
        },
        writeStderr: () => {},
        startStdio: async () => undefined,
      });
      assert.equal(cliUpgRc, 0);
      assert.equal(cliResolveCalled, true);
      assert.equal(cliProbeCalled, true);
      const cliUpgReport = JSON.parse(cliUpgOut) as {
        update_check: {
          pypi: { status: string; current_version: string; update_available: boolean };
          version_drift_local: boolean;
        };
      };
      assert.equal(cliUpgReport.update_check.pypi.current_version, "2.0.0");
      assert.equal(cliUpgReport.update_check.pypi.status, "update_available");
      assert.equal(cliUpgReport.update_check.pypi.update_available, true);
      assert.equal(cliUpgReport.update_check.version_drift_local, true);

      // A2-08: doctor --live reports DEGRADED + OPS-DOCTOR-WARN on npm or PyPI registry error, PASS when OK or --offline
      let npmErrDocOut = "";
      const npmErrDocRc = await runDoctorCli({
        argv: ["--live", "--json"],
        env: {},
        homeDir: tmp,
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () => new Response("unavailable", { status: 503 }),
        pypiDnsLookupFn: PUBLIC_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: PACKAGE_VERSION } }), { status: 200 }),
        resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: false }),
        probePythonVersionFn: async () => ({ ok: true, version: PACKAGE_VERSION }),
        writeStdout: (s) => {
          npmErrDocOut += s;
        },
        writeStderr: () => {},
      });
      assert.equal(npmErrDocRc, 0);
      const npmErrDoc = JSON.parse(npmErrDocOut) as {
        status: string;
        diagnostic_code: string;
        update_check: { npm: { status: string }; pypi: { status: string } };
      };
      assert.equal(npmErrDoc.status, "DEGRADED");
      assert.equal(npmErrDoc.diagnostic_code, "OPS-DOCTOR-WARN");
      assert.equal(npmErrDoc.update_check.npm.status, "error");
      assert.equal(npmErrDoc.update_check.pypi.status, "up_to_date");

      let pypiErrDocOut = "";
      const pypiErrDocRc = await runDoctorCli({
        argv: ["--live", "--json"],
        env: {},
        homeDir: tmp,
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () =>
          new Response(JSON.stringify({ version: PACKAGE_VERSION }), { status: 200 }),
        pypiDnsLookupFn: PRIVATE_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: PACKAGE_VERSION } }), { status: 200 }),
        resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: false }),
        probePythonVersionFn: async () => ({ ok: true, version: PACKAGE_VERSION }),
        writeStdout: (s) => {
          pypiErrDocOut += s;
        },
        writeStderr: () => {},
      });
      assert.equal(pypiErrDocRc, 0);
      const pypiErrDoc = JSON.parse(pypiErrDocOut) as {
        status: string;
        diagnostic_code: string;
        update_check: { npm: { status: string }; pypi: { status: string } };
      };
      assert.equal(pypiErrDoc.status, "DEGRADED");
      assert.equal(pypiErrDoc.diagnostic_code, "OPS-DOCTOR-WARN");
      assert.equal(pypiErrDoc.update_check.npm.status, "up_to_date");
      assert.equal(pypiErrDoc.update_check.pypi.status, "error");

      let liveOkDocOut = "";
      const liveOkDocRc = await runDoctorCli({
        argv: ["--live", "--json"],
        env: {},
        homeDir: tmp,
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () =>
          new Response(JSON.stringify({ version: PACKAGE_VERSION }), { status: 200 }),
        pypiDnsLookupFn: PUBLIC_DNS,
        pypiFetchFn: async () =>
          new Response(JSON.stringify({ info: { version: PACKAGE_VERSION } }), { status: 200 }),
        resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: false }),
        probePythonVersionFn: async () => ({ ok: true, version: PACKAGE_VERSION }),
        writeStdout: (s) => {
          liveOkDocOut += s;
        },
        writeStderr: () => {},
      });
      assert.equal(liveOkDocRc, 0);
      const liveOkDoc = JSON.parse(liveOkDocOut) as {
        status: string;
        diagnostic_code: string;
      };
      assert.equal(liveOkDoc.status, "PASS");
      assert.equal(liveOkDoc.diagnostic_code, "OPS-DOCTOR-000");

      let liveOfflineDocOut = "";
      const liveOfflineDocRc = await runDoctorCli({
        argv: ["--live", "--offline", "--json"],
        env: {},
        homeDir: tmp,
        resolvePythonFn: () => ({ pythonBin: "/usr/bin/python3", useRepoPythonPath: false }),
        probePythonVersionFn: async () => ({ ok: true, version: PACKAGE_VERSION }),
        writeStdout: (s) => {
          liveOfflineDocOut += s;
        },
        writeStderr: () => {},
      });
      assert.equal(liveOfflineDocRc, 0);
      const liveOfflineDoc = JSON.parse(liveOfflineDocOut) as {
        status: string;
        diagnostic_code: string;
        offline: boolean;
      };
      assert.equal(liveOfflineDoc.status, "PASS");
      assert.equal(liveOfflineDoc.diagnostic_code, "OPS-DOCTOR-000");
      assert.equal(liveOfflineDoc.offline, true);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
