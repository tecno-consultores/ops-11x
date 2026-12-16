// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-038 / OPS-DEPLOY-GATE-01: Read-only/plan/gate Python engine bridge (zero shell interpolation, zero live mutation).

import { execFileSync } from "node:child_process";
import { resolve } from "node:path";

export interface EngineExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export type EngineExecutor = (
  moduleName: string,
  args: string[],
) => EngineExecResult;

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

export function resolveDefaultRepoRoot(): string {
  return resolve(__dirname, "..", "..", "..");
}

export function createPythonEngineExecutor(
  repoRoot: string = resolveDefaultRepoRoot(),
): EngineExecutor {
  return (moduleName: string, args: string[]): EngineExecResult => {
    if (!ALLOWED_MODULES.has(moduleName)) {
      throw new Error(`OPS-DEPLOY-GATE-01: disallowed engine module '${moduleName}'`);
    }
    try {
      const stdout = execFileSync("python3", ["-m", moduleName, ...args], {
        cwd: repoRoot,
        env: {
          ...process.env,
          PYTHONPATH: repoRoot,
          PYTHONDONTWRITEBYTECODE: "1",
          QA_OFFLINE: "1",
          NO_COLOR: "1",
        },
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
      return {
        exitCode: typeof err.status === "number" ? err.status : 1,
        stdout: err.stdout ? String(err.stdout) : "",
        stderr: err.stderr ? String(err.stderr) : String(err.message ?? "engine error"),
      };
    }
  };
}
