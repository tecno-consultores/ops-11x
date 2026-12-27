// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-092, REQ-093, REQ-110: Offline-by-default CLI doctor with opt-in --live SSRF-guarded npm + PyPI update check.

import { homedir } from "node:os";
import {
  probeInstalledPythonEngineVersion,
  resolvePythonRuntime,
  type PythonRuntimeResolution,
  type PythonVersionProbeResult,
} from "./engineBridge";
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  isOfflineEnv,
  probeDualUpdateCheck,
  type DnsLookupAllFn,
  type DualUpdateCheckResult,
} from "./updateCheck";
import { findStaleNpxCacheTargets } from "./upgrade";

export const DOCTOR_HELP_TEXT = [
  `${PACKAGE_NAME} v${PACKAGE_VERSION} — doctor`,
  "",
  "Usage:",
  "  mcp-ops-11x doctor [--live] [--offline] [--json] [--help]",
  "",
  "Options:",
  "  --live      Probe npmjs & PyPI registries via SSRF-guarded HTTPS for available updates",
  "  --offline   Force zero-egress offline mode (skip registry checks)",
  "  --json      Emit deterministic JSON doctor report",
  "  --help, -h  Show this help message",
].join("\n");

const ALLOWED_DOCTOR_FLAGS = new Set([
  "--live",
  "--offline",
  "--json",
  "--help",
  "-h",
]);

export interface DoctorCliOptions {
  readonly argv: readonly string[];
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
  readonly npmCurrentVersion?: string;
  readonly pypiCurrentVersion?: string;
  readonly npmFetchFn?: typeof fetch;
  readonly npmDnsLookupFn?: DnsLookupAllFn;
  readonly pypiFetchFn?: typeof fetch;
  readonly pypiDnsLookupFn?: DnsLookupAllFn;
  readonly resolvePythonFn?: () => PythonRuntimeResolution;
  readonly probePythonVersionFn?: (
    runtime: PythonRuntimeResolution,
  ) => Promise<PythonVersionProbeResult>;
  readonly writeStdout: (text: string) => void;
  readonly writeStderr: (text: string) => void;
}

export interface DoctorReport {
  readonly schema_version: "1.0.0";
  readonly command: "mcp-ops-11x doctor";
  readonly status: "PASS" | "DEGRADED";
  readonly exit_code: 0;
  readonly diagnostic_code: "OPS-DOCTOR-000" | "OPS-DOCTOR-WARN";
  readonly package: string;
  readonly version: string;
  readonly live: boolean;
  readonly offline: boolean;
  readonly python_runtime: {
    readonly resolved: boolean;
    readonly python_bin?: string;
    readonly use_repo_pythonpath?: boolean;
    readonly engine_version?: string;
    readonly error?: string;
  };
  readonly npx_cache_entries: number;
  readonly update_check: DualUpdateCheckResult;
}

async function inspectPythonRuntime(
  opts: DoctorCliOptions,
  env: Readonly<Record<string, string | undefined>>,
): Promise<DoctorReport["python_runtime"]> {
  let resolved: PythonRuntimeResolution;
  try {
    resolved = opts.resolvePythonFn
      ? opts.resolvePythonFn()
      : resolvePythonRuntime(undefined, env as NodeJS.ProcessEnv);
  } catch (err) {
    return {
      resolved: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
  if (!opts.probePythonVersionFn && opts.resolvePythonFn) {
    return {
      resolved: true,
      python_bin: resolved.pythonBin,
      use_repo_pythonpath: resolved.useRepoPythonPath,
    };
  }
  const probe = opts.probePythonVersionFn
    ? await opts.probePythonVersionFn(resolved)
    : await probeInstalledPythonEngineVersion(
        resolved,
        undefined,
        env as NodeJS.ProcessEnv,
      );
  if (!probe.ok) {
    return {
      resolved: false,
      python_bin: resolved.pythonBin,
      use_repo_pythonpath: resolved.useRepoPythonPath,
      error: probe.error ?? "Python engine import failed",
    };
  }
  return {
    resolved: true,
    python_bin: resolved.pythonBin,
    use_repo_pythonpath: resolved.useRepoPythonPath,
    engine_version: probe.version,
  };
}

function formatDoctorText(report: DoctorReport): string {
  const pyInfo = report.python_runtime.resolved
    ? `${report.python_runtime.python_bin}${report.python_runtime.engine_version ? ` (ops-11x ${report.python_runtime.engine_version})` : ""}`
    : `missing (${report.python_runtime.error ?? "unknown"})`;
  const lines = [
    `${report.package} v${report.version} Doctor Report [${report.status}]`,
    `  Live Mode:       ${String(report.live)}`,
    `  Offline:         ${String(report.offline)}`,
    `  Python Engine:   ${pyInfo}`,
    `  NPX Caches:      ${report.npx_cache_entries}`,
    `  npm Update:      ${report.update_check.npm.status} (current=${report.update_check.npm.current_version}${report.update_check.npm.latest_version ? ` latest=${report.update_check.npm.latest_version}` : ""})`,
    `  PyPI Update:     ${report.update_check.pypi.status} (current=${report.update_check.pypi.current_version}${report.update_check.pypi.latest_version ? ` latest=${report.update_check.pypi.latest_version}` : ""})`,
  ];
  return `${lines.join("\n")}\n`;
}

export async function runDoctorCli(opts: DoctorCliOptions): Promise<number> {
  const unknown = opts.argv.find((arg) => !ALLOWED_DOCTOR_FLAGS.has(arg));
  if (unknown !== undefined) {
    opts.writeStderr(
      `${JSON.stringify({
        schema_version: "1.0.0",
        command: "mcp-ops-11x doctor",
        status: "ERROR",
        exit_code: 2,
        diagnostic_code: "OPS-CLI-001",
        error: `Unknown flag for doctor: ${unknown}`,
        remediation: "Run `mcp-ops-11x doctor --help` for valid flags.",
      })}\n`,
    );
    return 2;
  }
  if (opts.argv.includes("--help") || opts.argv.includes("-h")) {
    opts.writeStdout(`${DOCTOR_HELP_TEXT}\n`);
    return 0;
  }
  const env = opts.env ?? process.env;
  const live = opts.argv.includes("--live");
  const offline = opts.argv.includes("--offline") || isOfflineEnv(env);
  const asJson = opts.argv.includes("--json");
  const homeDir = opts.homeDir ?? homedir();
  const customCache =
    env.npm_config_cache?.trim() || env.NPM_CONFIG_CACHE?.trim() || undefined;
  const pythonRuntime = await inspectPythonRuntime(opts, env);
  const detectedPypiVersion =
    opts.pypiCurrentVersion ?? pythonRuntime.engine_version;
  const updateCheck = await probeDualUpdateCheck({
    offline: !live || offline,
    npmCurrentVersion: opts.npmCurrentVersion,
    pypiCurrentVersion: detectedPypiVersion,
    npmFetchFn: opts.npmFetchFn,
    npmDnsLookupFn: opts.npmDnsLookupFn,
    pypiFetchFn: opts.pypiFetchFn,
    pypiDnsLookupFn: opts.pypiDnsLookupFn,
  });
  const report: DoctorReport = {
    schema_version: "1.0.0",
    command: "mcp-ops-11x doctor",
    status: pythonRuntime.resolved ? "PASS" : "DEGRADED",
    exit_code: 0,
    diagnostic_code: pythonRuntime.resolved ? "OPS-DOCTOR-000" : "OPS-DOCTOR-WARN",
    package: PACKAGE_NAME,
    version: PACKAGE_VERSION,
    live,
    offline,
    python_runtime: pythonRuntime,
    npx_cache_entries: findStaleNpxCacheTargets(homeDir, customCache).length,
    update_check: updateCheck,
  };
  opts.writeStdout(asJson ? `${JSON.stringify(report)}\n` : formatDoctorText(report));
  return 0;
}
