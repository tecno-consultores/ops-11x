// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-038, REQ-081 / OPS-DEPLOY-GATE-01: Async read-only/plan/gate Python engine bridge (zero shell, minimal env).

import { execFile } from "node:child_process";
import {
  accessSync,
  closeSync,
  constants,
  existsSync,
  openSync,
  readSync,
  statSync,
} from "node:fs";
import { basename, delimiter, isAbsolute, join, resolve } from "node:path";

export interface EngineExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export type EngineExecutor = (
  moduleName: string,
  args: string[],
) => EngineExecResult | Promise<EngineExecResult>;

export interface PythonRuntimeResolution {
  pythonBin: string;
  useRepoPythonPath: boolean;
}

const ALLOWED_MODULES = new Set<string>([
  "engine.inspect_topology",
  "engine.audit_hardening",
  "engine.deploy_gate",
  "engine.runbook_gen",
  "engine.bootstrap_ops",
  "engine.analyze_plan",
  "engine.dr_restore",
  "engine.audit_drift",
  "engine.verify_deploy",
]);

const ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "TMPDIR",
  "TEMP",
  "TMP",
  "LANG",
  "LC_ALL",
  "LC_CTYPE",
  "OPS11X_PYTHON_BIN",
  "OPS11X_DRIFT_ALLOW_CIDRS",
  "OPS11X_DRIFT_ALLOW_PORTS",
  "OPS11X_REQUIRE_HMAC",
  "OPS11X_COSIGN_BIN",
  "OPS11X_COSIGN_PUBLIC_KEY",
  "OPS11X_COSIGN_CERT_IDENTITY",
  "OPS11X_COSIGN_CERT_OIDC_ISSUER",
  "QA11X_ATTESTATION_HMAC_KEY",
  "QA11X_ATTESTATION_KEY",
  "FLEET_SIGNING_KEY",
] as const;

const PYTHON_CANDIDATES = [
  "python3.15",
  "python3.14",
  "python3.13",
  "python3.12",
  "python3",
] as const;

const PYTHON_BIN_NAME_RE = /^python(\d+(\.\d+)*)?$/i;
const ANSI_RE = /\x1b\[[0-9;]*[A-Za-z]/g;
const STDERR_SECRET_RES = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bpypi-[A-Za-z0-9_-]{16,}\b/g,
  /\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b/g,
  /\b[a-z0-9_]*(?:password|passwd|secret|api_key|private_key|access_key|client_secret|passphrase|token)\s*[:=]\s*(?:'[^']{6,}'|"[^"]{6,}"|[^\s'"]{6,})/gi,
];

const MISSING_ENGINE_HINT =
  "Install the Python engine via 'uv tool install ops-11x' or 'pip install ops-11x', or set OPS11X_PYTHON_BIN.";
const MAX_STDERR_CHARS = 2048;

export function resolveDefaultRepoRoot(): string {
  return resolve(__dirname, "..", "..", "..");
}

function isExecutableFile(candidate: string): boolean {
  try {
    if (!existsSync(candidate) || !statSync(candidate).isFile()) {
      return false;
    }
    accessSync(candidate, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function isValidPythonExecutable(candidate: string): boolean {
  if (!isAbsolute(candidate) || !isExecutableFile(candidate)) {
    return false;
  }
  return PYTHON_BIN_NAME_RE.test(basename(candidate));
}

export function findExecutableInPath(
  binName: string,
  pathEnv: string | undefined = process.env.PATH,
): string | null {
  if (!pathEnv) return null;
  for (const rawDir of pathEnv.split(delimiter)) {
    const dir = rawDir.trim();
    if (!dir || !isAbsolute(dir)) continue;
    const candidate = join(dir, binName);
    if (isExecutableFile(candidate)) {
      return candidate;
    }
  }
  return null;
}

function extractShebangExecutable(shebangBody: string): string | null {
  const trimmed = shebangBody.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('"') || trimmed.startsWith("'")) {
    const quote = trimmed[0];
    const endIdx = trimmed.indexOf(quote, 1);
    return endIdx > 1 ? trimmed.slice(1, endIdx) : null;
  }
  const tokens = trimmed.split(/\s+/);
  for (let i = tokens.length; i >= 1; i -= 1) {
    const candidate = tokens.slice(0, i).join(" ");
    if (candidate.endsWith("/env") || candidate === "env") {
      return null;
    }
    if (isValidPythonExecutable(candidate)) {
      return candidate;
    }
  }
  return null;
}

export function parsePythonShebang(scriptPath: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(scriptPath, "r");
    const buf = Buffer.alloc(1024);
    const bytesRead = readSync(fd, buf, 0, buf.length, 0);
    const firstLine =
      buf.subarray(0, bytesRead).toString("utf-8").split(/\r?\n/)[0] ?? "";
    if (!firstLine.startsWith("#!")) return null;
    const exe = extractShebangExecutable(firstLine.slice(2));
    if (!exe || exe.endsWith("/env") || exe === "env") return null;
    return isValidPythonExecutable(exe) ? exe : null;
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore descriptor close errors on transient paths.
      }
    }
  }
}

function pickMonorepoPython(pathEnv: string | undefined): string {
  for (const name of PYTHON_CANDIDATES) {
    const found = findExecutableInPath(name, pathEnv);
    if (found) return found;
  }
  return "python3";
}

export function resolvePythonRuntime(
  repoRoot: string = resolveDefaultRepoRoot(),
  env: NodeJS.ProcessEnv = process.env,
): PythonRuntimeResolution {
  const hasRepoEngine = existsSync(join(repoRoot, "engine", "__init__.py"));
  const explicitBin = env.OPS11X_PYTHON_BIN?.trim();
  if (explicitBin) {
    if (!isValidPythonExecutable(explicitBin)) {
      throw new Error(
        `Invalid or disallowed OPS11X_PYTHON_BIN executable path: '${explicitBin}'`,
      );
    }
    return { pythonBin: explicitBin, useRepoPythonPath: hasRepoEngine };
  }
  if (hasRepoEngine) {
    return {
      pythonBin: pickMonorepoPython(env.PATH),
      useRepoPythonPath: true,
    };
  }
  const cliPath = findExecutableInPath("ops-11x", env.PATH);
  const shebangPython = cliPath ? parsePythonShebang(cliPath) : null;
  if (shebangPython) {
    return { pythonBin: shebangPython, useRepoPythonPath: false };
  }
  return { pythonBin: "python3", useRepoPythonPath: false };
}

function buildMinimalChildEnv(
  env: NodeJS.ProcessEnv,
  repoRoot: string,
  useRepoPythonPath: boolean,
): NodeJS.ProcessEnv {
  const childEnv: NodeJS.ProcessEnv = {
    PYTHONDONTWRITEBYTECODE: "1",
    QA_OFFLINE: "1",
    NO_COLOR: "1",
  };
  for (const key of ENV_ALLOWLIST) {
    const val = env[key];
    if (val !== undefined) {
      childEnv[key] = val;
    }
  }
  if (useRepoPythonPath) {
    childEnv.PYTHONPATH = repoRoot;
  } else {
    delete childEnv.PYTHONPATH;
  }
  return childEnv;
}

export function sanitizeEngineStderr(rawStderr: string): string {
  let clean = rawStderr.replace(ANSI_RE, "").trim();
  for (const pattern of STDERR_SECRET_RES) {
    clean = clean.replace(pattern, "[REDACTED_SEC06]");
  }
  if (/No module named ['"]?engine\b/.test(clean)) {
    clean = `${clean} (${MISSING_ENGINE_HINT})`;
  }
  return clean.length > MAX_STDERR_CHARS
    ? `${clean.slice(0, MAX_STDERR_CHARS)}…`
    : clean;
}

export function createPythonEngineExecutor(
  repoRoot: string = resolveDefaultRepoRoot(),
  env: NodeJS.ProcessEnv = process.env,
): EngineExecutor {
  const cachedRuntime = resolvePythonRuntime(repoRoot, env);
  return (moduleName: string, args: string[]): Promise<EngineExecResult> => {
    if (!ALLOWED_MODULES.has(moduleName)) {
      throw new Error(
        `OPS-DEPLOY-GATE-01: disallowed engine module '${moduleName}'`,
      );
    }
    const { pythonBin, useRepoPythonPath } = cachedRuntime;
    const childEnv = buildMinimalChildEnv(env, repoRoot, useRepoPythonPath);
    return new Promise((resolvePromise) => {
      execFile(
        pythonBin,
        ["-m", moduleName, ...args],
        {
          cwd: useRepoPythonPath ? repoRoot : process.cwd(),
          env: childEnv,
          encoding: "utf-8",
          timeout: 30_000,
          maxBuffer: 8 * 1024 * 1024,
        },
        (error, stdout, stderr) => {
          if (!error) {
            resolvePromise({ exitCode: 0, stdout, stderr: "" });
            return;
          }
          const execErr = error as { code?: number | string; message?: string };
          const exitCode = typeof execErr.code === "number" ? execErr.code : 1;
          const rawErr = stderr || execErr.message || "engine error";
          resolvePromise({
            exitCode,
            stdout: stdout || "",
            stderr: sanitizeEngineStderr(rawErr),
          });
        },
      );
    });
  };
}
