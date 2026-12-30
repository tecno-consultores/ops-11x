// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-094, REQ-110 / OPS-DEPLOY-GATE-01: Assisted CLI upgrade with atomic anti-symlink _npx cache pruning (zero silent installs).

import {
  existsSync,
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import {
  probeInstalledPythonEngineVersion,
  resolvePythonRuntime,
  type PythonRuntimeResolution,
  type PythonVersionProbeResult,
} from "./engineBridge";
import {
  PACKAGE_NAME,
  PACKAGE_VERSION,
  PYPI_VERSION_NOT_INSTALLED,
  PYPI_VERSION_UNKNOWN,
  RECOMMENDED_NPM_UPGRADE_CMD,
  RECOMMENDED_PYPI_UPGRADE_CMD,
  isOfflineEnv,
  parseStrictSemver,
  probeDualUpdateCheck,
  type DnsLookupAllFn,
  type DualUpdateCheckResult,
} from "./updateCheck";

const CLI_BIN_NAME = "mcp-ops-11x";
const RELOAD_NOTICE =
  "Restart or reload the MCP server in your IDE (active stdio processes retain the previous version in memory until reloaded).";

export const UPGRADE_HELP_TEXT = [
  `${PACKAGE_NAME} v${PACKAGE_VERSION} — upgrade`,
  "",
  "Usage:",
  "  mcp-ops-11x upgrade [--cache-only] [--offline] [--dry-run] [--json] [--help]",
  "",
  "Options:",
  "  --cache-only    Prune stale npx cache entries only (skips network registry checks)",
  "  --offline       Skip npmjs & PyPI latest-version checks (zero network egress)",
  "  --dry-run       Report targeted npx cache paths without deleting files",
  "  --json          Emit deterministic JSON upgrade report",
  "  --help, -h      Show this help message",
].join("\n");

const ALLOWED_UPGRADE_FLAGS = new Set([
  "--cache-only",
  "--offline",
  "--dry-run",
  "--json",
  "--help",
  "-h",
]);

export interface PythonRuntimeInspection {
  readonly resolved: boolean;
  readonly python_bin?: string;
  readonly use_repo_pythonpath?: boolean;
  readonly engine_version?: string;
  readonly error?: string;
}

export interface PythonRuntimeProbeHooks {
  readonly resolvePythonFn?: () => PythonRuntimeResolution;
  readonly probePythonVersionFn?: (
    runtime: PythonRuntimeResolution,
  ) => Promise<PythonVersionProbeResult>;
}

export interface UpgradeCliOptions extends PythonRuntimeProbeHooks {
  readonly argv: readonly string[];
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly homeDir?: string;
  readonly activePackageDir?: string;
  readonly npmCurrentVersion?: string;
  readonly pypiCurrentVersion?: string;
  readonly npmFetchFn?: typeof fetch;
  readonly npmDnsLookupFn?: DnsLookupAllFn;
  readonly pypiFetchFn?: typeof fetch;
  readonly pypiDnsLookupFn?: DnsLookupAllFn;
  readonly writeStdout: (text: string) => void;
  readonly writeStderr: (text: string) => void;
}

export interface UpgradeReport {
  readonly schema_version: "1.0.0";
  readonly command: "mcp-ops-11x upgrade";
  readonly status: "PASS";
  readonly exit_code: 0;
  readonly diagnostic_code: "OPS-UPGRADE-000";
  readonly dry_run: boolean;
  readonly cache_only: boolean;
  readonly offline: boolean;
  readonly current_version: string;
  readonly update_check: DualUpdateCheckResult;
  readonly targeted_paths: readonly string[];
  readonly removed_paths: readonly string[];
  readonly upgrade_commands: {
    readonly npm: string;
    readonly pypi_uv: string;
    readonly pypi_pip: string;
  };
  readonly reload_notice: string;
}

function hasExtraDepSection(section: unknown): boolean {
  return typeof section === "object" && section !== null && Object.keys(section).length > 0;
}

function isExclusivePackageNpxHash(hashDirPath: string): boolean {
  const pkgJsonPath = join(hashDirPath, "package.json");
  if (!existsSync(pkgJsonPath)) {
    return false;
  }
  try {
    const parsed = JSON.parse(readFileSync(pkgJsonPath, "utf8")) as {
      dependencies?: Record<string, unknown>;
      devDependencies?: unknown;
      optionalDependencies?: unknown;
    };
    const deps = parsed.dependencies;
    if (!deps || !Object.hasOwn(deps, PACKAGE_NAME)) {
      return false;
    }
    return (
      Object.keys(deps).every((k) => k === PACKAGE_NAME) &&
      !hasExtraDepSection(parsed.devDependencies) &&
      !hasExtraDepSection(parsed.optionalDependencies)
    );
  } catch {
    return false;
  }
}

export function resolveNpxRoot(homeDir: string, customCache?: string): string {
  const trimmed = customCache?.trim();
  return trimmed ? join(trimmed, "_npx") : join(homeDir, ".npm", "_npx");
}

function canonicalizePath(targetPath: string): string {
  try {
    return realpathSync(targetPath);
  } catch {
    return resolve(targetPath);
  }
}

function isPathInsideOrEqual(candidate: string, ancestor: string): boolean {
  const rel = relative(canonicalizePath(ancestor), canonicalizePath(candidate));
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

export function findStaleNpxCacheTargets(
  homeDir: string,
  customCache?: string,
  activeDir: string = __dirname,
): string[] {
  const npxRoot = resolveNpxRoot(homeDir, customCache);
  if (!existsSync(npxRoot)) {
    return [];
  }
  let entries;
  try {
    entries = readdirSync(npxRoot, { withFileTypes: true });
  } catch {
    return [];
  }
  const targets: string[] = [];
  for (const dirent of entries) {
    if (!dirent.isDirectory()) {
      continue;
    }
    const hashDirPath = join(npxRoot, dirent.name);
    if (isPathInsideOrEqual(activeDir, hashDirPath)) {
      continue;
    }
    const pkgDir = join(hashDirPath, "node_modules", ...PACKAGE_NAME.split("/"));
    if (!existsSync(pkgDir)) {
      continue;
    }
    if (isExclusivePackageNpxHash(hashDirPath)) {
      targets.push(hashDirPath);
      continue;
    }
    targets.push(pkgDir);
    const binPath = join(hashDirPath, "node_modules", ".bin", CLI_BIN_NAME);
    if (existsSync(binPath)) {
      targets.push(binPath);
    }
  }
  return targets;
}

function assertSafeBoundaryAncestors(boundary: string): void {
  const resolvedBoundary = resolve(boundary);
  const parentDir = dirname(resolvedBoundary);
  for (const dir of [parentDir, resolvedBoundary]) {
    try {
      if (lstatSync(dir).isSymbolicLink()) {
        throw new Error(`SEC-PATH-01: Refusing symlink npx cache boundary: ${dir}`);
      }
    } catch (err) {
      if (err instanceof Error && (err as NodeJS.ErrnoException).code === "ENOENT") {
        continue;
      }
      throw err;
    }
  }
}

export function assertSafePruneTarget(boundary: string, targetPath: string): void {
  assertSafeBoundaryAncestors(boundary);
  const resolvedBoundary = resolve(boundary);
  const resolvedTarget = resolve(targetPath);
  const rel = relative(resolvedBoundary, resolvedTarget);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(`SEC-PATH-01: Refusing cache prune outside boundary: ${targetPath}`);
  }
  const binSuffix = join("node_modules", ".bin", CLI_BIN_NAME);
  const segments = rel.split(sep);
  const limit = resolvedTarget.endsWith(binSuffix)
    ? Math.max(0, segments.length - 1)
    : segments.length;
  let cursor = resolvedBoundary;
  for (let i = 0; i < limit; i += 1) {
    cursor = join(cursor, segments[i]);
    if (lstatSync(cursor).isSymbolicLink()) {
      throw new Error(`SEC-PATH-01: Refusing symlink in npx cache prune path: ${cursor}`);
    }
  }
}

function pruneTargets(
  targets: readonly string[],
  boundary: string,
  dryRun: boolean,
): string[] {
  if (dryRun) {
    return [];
  }
  for (const targetPath of targets) {
    assertSafePruneTarget(boundary, targetPath);
  }
  const removed: string[] = [];
  for (const targetPath of targets) {
    rmSync(targetPath, { recursive: true, force: true });
    removed.push(targetPath);
  }
  return removed;
}

function formatUpgradeText(report: UpgradeReport): string {
  const mode = report.dry_run ? "DRY-RUN" : "APPLIED";
  const lines = [
    `[ops-11x upgrade | ${mode}] current=${report.current_version} npm=${report.update_check.npm.status} pypi=${report.update_check.pypi.status} cache_targets=${report.targeted_paths.length} removed=${report.removed_paths.length}`,
    ...report.targeted_paths.map((p) => `  - ${p}`),
    `  npm upgrade:  ${report.upgrade_commands.npm}`,
    `  PyPI (uv):    ${report.upgrade_commands.pypi_uv}`,
    `  PyPI (pip):   ${report.upgrade_commands.pypi_pip}`,
    `  Notice:       ${report.reload_notice}`,
  ];
  return `${lines.join("\n")}\n`;
}

export function resolveCustomCache(
  env: Readonly<Record<string, string | undefined>>,
): string | undefined {
  return env.npm_config_cache?.trim() || env.NPM_CONFIG_CACHE?.trim() || undefined;
}

export async function inspectPythonRuntime(
  hooks: PythonRuntimeProbeHooks,
  env: Readonly<Record<string, string | undefined>>,
): Promise<PythonRuntimeInspection> {
  let resolved: PythonRuntimeResolution;
  try {
    resolved = hooks.resolvePythonFn
      ? hooks.resolvePythonFn()
      : resolvePythonRuntime(undefined, env as NodeJS.ProcessEnv);
  } catch (err) {
    return {
      resolved: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
  if (!hooks.probePythonVersionFn && hooks.resolvePythonFn) {
    return {
      resolved: true,
      python_bin: resolved.pythonBin,
      use_repo_pythonpath: resolved.useRepoPythonPath,
    };
  }
  const probe = hooks.probePythonVersionFn
    ? await hooks.probePythonVersionFn(resolved)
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

export function resolveDetectedPypiVersion(
  explicitVersion: string | undefined,
  runtime: PythonRuntimeInspection,
): string {
  if (explicitVersion !== undefined) {
    return explicitVersion;
  }
  if (!runtime.resolved) {
    return PYPI_VERSION_NOT_INSTALLED;
  }
  if (!runtime.engine_version || parseStrictSemver(runtime.engine_version) === null) {
    return PYPI_VERSION_UNKNOWN;
  }
  return runtime.engine_version.trim();
}

async function resolveUpgradePypiVersion(
  opts: UpgradeCliOptions,
  env: Readonly<Record<string, string | undefined>>,
): Promise<string> {
  if (opts.pypiCurrentVersion !== undefined) {
    return opts.pypiCurrentVersion;
  }
  const pythonRuntime = await inspectPythonRuntime(opts, env);
  return resolveDetectedPypiVersion(undefined, pythonRuntime);
}

export async function runUpgradeCli(opts: UpgradeCliOptions): Promise<number> {
  const unknown = opts.argv.find((arg) => !ALLOWED_UPGRADE_FLAGS.has(arg));
  if (unknown !== undefined) {
    opts.writeStderr(
      `${JSON.stringify({
        schema_version: "1.0.0",
        command: "mcp-ops-11x upgrade",
        status: "ERROR",
        exit_code: 2,
        diagnostic_code: "OPS-CLI-001",
        error: `Unknown flag for upgrade: ${unknown}`,
        remediation: "Run `mcp-ops-11x upgrade --help` for valid flags.",
      })}\n`,
    );
    return 2;
  }
  if (opts.argv.includes("--help") || opts.argv.includes("-h")) {
    opts.writeStdout(`${UPGRADE_HELP_TEXT}\n`);
    return 0;
  }
  const env = opts.env ?? process.env;
  const dryRun = opts.argv.includes("--dry-run");
  const cacheOnly = opts.argv.includes("--cache-only");
  const offline = opts.argv.includes("--offline") || cacheOnly || isOfflineEnv(env);
  const asJson = opts.argv.includes("--json");
  const homeDir = opts.homeDir ?? homedir();
  const customCache = resolveCustomCache(env);
  const npxRoot = resolveNpxRoot(homeDir, customCache);
  const targeted = findStaleNpxCacheTargets(
    homeDir,
    customCache,
    opts.activePackageDir ?? __dirname,
  );
  let removed: string[];
  try {
    removed = pruneTargets(targeted, npxRoot, dryRun);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    opts.writeStderr(
      `${JSON.stringify({
        schema_version: "1.0.0",
        command: "mcp-ops-11x upgrade",
        status: "ERROR",
        exit_code: 1,
        diagnostic_code: "OPS-UPGRADE-SEC-001",
        error: msg,
      })}\n`,
    );
    return 1;
  }
  const detectedPypiVersion = await resolveUpgradePypiVersion(opts, env);
  const updateCheck = await probeDualUpdateCheck({
    offline,
    npmCurrentVersion: opts.npmCurrentVersion,
    pypiCurrentVersion: detectedPypiVersion,
    npmFetchFn: opts.npmFetchFn,
    npmDnsLookupFn: opts.npmDnsLookupFn,
    pypiFetchFn: opts.pypiFetchFn,
    pypiDnsLookupFn: opts.pypiDnsLookupFn,
  });
  const report: UpgradeReport = {
    schema_version: "1.0.0",
    command: "mcp-ops-11x upgrade",
    status: "PASS",
    exit_code: 0,
    diagnostic_code: "OPS-UPGRADE-000",
    dry_run: dryRun,
    cache_only: cacheOnly,
    offline,
    current_version: updateCheck.npm.current_version,
    update_check: updateCheck,
    targeted_paths: targeted,
    removed_paths: removed,
    upgrade_commands: {
      npm: RECOMMENDED_NPM_UPGRADE_CMD,
      pypi_uv: "uv tool upgrade ops-11x",
      pypi_pip: "pip install -U ops-11x",
    },
    reload_notice: `${RELOAD_NOTICE} (${RECOMMENDED_PYPI_UPGRADE_CMD})`,
  };
  opts.writeStdout(asJson ? `${JSON.stringify(report)}\n` : formatUpgradeText(report));
  return 0;
}
