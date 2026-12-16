// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-022 / SEC-PATH-01: Workspace confinement guard blocking traversal and symlink escapes.

import { existsSync, lstatSync, readlinkSync, realpathSync, statSync } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";

export class PathSecurityError extends Error {
  constructor(message: string) {
    super(`SEC-PATH-01: ${message}`);
    this.name = "PathSecurityError";
  }
}

const TRAVERSAL_SEGMENT_RE = /(^|[\\/])\.\.([\\/]|$)/;

function resolveCanonicalPath(targetPath: string, depth: number = 0): string {
  if (depth > 16) {
    throw new PathSecurityError(`Symlink loop or excessive indirection: ${targetPath}`);
  }
  if (existsSync(targetPath)) {
    return realpathSync(targetPath);
  }
  try {
    const lst = lstatSync(targetPath);
    if (lst.isSymbolicLink()) {
      const linkDest = readlinkSync(targetPath);
      const nextTarget = isAbsolute(linkDest)
        ? resolve(linkDest)
        : resolve(dirname(targetPath), linkDest);
      return resolveCanonicalPath(nextTarget, depth + 1);
    }
  } catch {
    // Path does not exist even as a dangling symlink; resolve via canonical parent.
  }
  const parent = dirname(targetPath);
  if (parent === targetPath) {
    return resolve(targetPath);
  }
  return join(resolveCanonicalPath(parent, depth + 1), basename(targetPath));
}

export function resolveSafeWorkspaceRoot(workspacePath: string): string {
  if (!workspacePath || workspacePath.includes("\0")) {
    throw new PathSecurityError("Workspace path must be a non-empty valid path");
  }
  if (TRAVERSAL_SEGMENT_RE.test(workspacePath)) {
    throw new PathSecurityError("Path traversal segments ('..') are forbidden");
  }
  const resolved = resolve(workspacePath);
  if (!existsSync(resolved) || !statSync(resolved).isDirectory()) {
    throw new PathSecurityError(`Workspace directory does not exist: ${resolved}`);
  }
  return realpathSync(resolved);
}

export function resolveSafeWorkspaceFile(
  workspaceRoot: string,
  candidatePath: string,
): string {
  if (!candidatePath || candidatePath.includes("\0")) {
    throw new PathSecurityError("Candidate path must be non-empty");
  }
  if (TRAVERSAL_SEGMENT_RE.test(candidatePath)) {
    throw new PathSecurityError("Path traversal segments ('..') are forbidden");
  }
  const realRoot = resolveSafeWorkspaceRoot(workspaceRoot);
  const joined = isAbsolute(candidatePath)
    ? resolve(candidatePath)
    : resolve(realRoot, candidatePath);
  const canonical = resolveCanonicalPath(joined);
  if (canonical !== realRoot && !canonical.startsWith(realRoot + sep)) {
    throw new PathSecurityError(
      `Resolved path escapes workspace boundary: ${candidatePath}`,
    );
  }
  return canonical;
}
