// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-038 / OPS-DEPLOY-GATE-01: Read-only/plan/gate Python engine bridge (zero shell interpolation, zero live mutation).

import { execFileSync } from "node:child_process";
import { closeSync, existsSync, openSync, readSync, statSync } from "node:fs";
import { delimiter, join, resolve } from "node:path";

export interface EngineExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export type EngineExecutor = (
  moduleName: string,
  args: string[],
) => EngineExecResult;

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
]);

const MISSING_ENGINE_HINT =
  "Install the Python engine via 'uv tool install ops-11x' or 'pip install ops-11x', or set OPS11X_PYTHON_BIN.";

export function resolveDefaultRepoRoot(): string {
  return resolve(__dirname, "..", "..", "..");
}

export function findExecutableInPath(
  binName: string,
  pathEnv: string | undefined = process.env.PATH,
): string | null {
  if (!pathEnv) return null;
  for (const rawDir of pathEnv.split(delimiter)) {
    const dir = rawDir.trim();
    if (!dir) continue;
    const candidate = join(dir, binName);
    try {
      if (existsSync(candidate) && statSync(candidate).isFile()) {
        return candidate;
      }
    } catch {
      continue;
    }
  }
  return null;
}

export function parsePythonShebang(scriptPath: string): string | null {
  let fd: number | undefined;
  try {
    fd = openSync(scriptPath, "r");
    const buf = Buffer.alloc(256);
    const bytesRead = readSync(fd, buf, 0, buf.length, 0);
    const firstLine = buf.subarray(0, bytesRead).toString("utf-8").split(/\r?\n/)[0] ?? "";
    if (!firstLine.startsWith("#!")) return null;
    const tokens = firstLine.slice(2).trim().split(/\s+/);
    const exe = tokens[0] ?? "";
    if (!exe || exe.endsWith("/env") || exe === "env") return null;
    return existsSync(exe) ? exe : null;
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

export function resolvePythonRuntime(
  repoRoot: string = resolveDefaultRepoRoot(),
  env: NodeJS.ProcessEnv = process.env,
): PythonRuntimeResolution {
  const hasRepoEngine = existsSync(join(repoRoot, "engine", "__init__.py"));
  const explicitBin = env.OPS11X_PYTHON_BIN?.trim();
  if (explicitBin) {
    return { pythonBin: explicitBin, useRepoPythonPath: hasRepoEngine };
  }
  if (hasRepoEngine) {
    return { pythonBin: "python3", useRepoPythonPath: true };
  }
  const cliPath = findExecutableInPath("ops-11x", env.PATH);
  const shebangPython = cliPath ? parsePythonShebang(cliPath) : null;
  if (shebangPython) {
    return { pythonBin: shebangPython, useRepoPythonPath: false };
  }
  return { pythonBin: "python3", useRepoPythonPath: false };
}

export function createPythonEngineExecutor(
  repoRoot: string = resolveDefaultRepoRoot(),
  env: NodeJS.ProcessEnv = process.env,
): EngineExecutor {
  return (moduleName: string, args: string[]): EngineExecResult => {
    if (!ALLOWED_MODULES.has(moduleName)) {
      throw new Error(`OPS-DEPLOY-GATE-01: disallowed engine module '${moduleName}'`);
    }
    const { pythonBin, useRepoPythonPath } = resolvePythonRuntime(repoRoot, env);
    const childEnv: NodeJS.ProcessEnv = {
      ...env,
      PYTHONDONTWRITEBYTECODE: "1",
      QA_OFFLINE: "1",
      NO_COLOR: "1",
    };
    if (useRepoPythonPath) {
      childEnv.PYTHONPATH = repoRoot;
    }
    try {
      const stdout = execFileSync(pythonBin, ["-m", moduleName, ...args], {
        cwd: useRepoPythonPath ? repoRoot : process.cwd(),
        env: childEnv,
        encoding: "utf-8",
        timeout: 30_000,
        maxBuffer: 8 * 1024 * 1024,
      });
      return { exitCode: 0, stdout, stderr: "" };
    } catch (error: unknown) {
      const err = error as {
        status?: number;
        stdout?: string | Buffer;
        stderr?: string | Buffer;
        message?: string;
      };
      const rawStderr = err.stderr
        ? String(err.stderr)
        : String(err.message ?? "engine error");
      const stderr = /No module named ['"]?engine\b/.test(rawStderr)
        ? `${rawStderr.trim()} (${MISSING_ENGINE_HINT})`
        : rawStderr;
      return {
        exitCode: typeof err.status === "number" ? err.status : 1,
        stdout: err.stdout ? String(err.stdout) : "",
        stderr,
      };
    }
  };
}
