#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-110: Offline TypeScript Compiler API AST linter for mcp-server/src/**/*.ts (zero extra deps).

import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
let ts;
try {
  ts = require("/opt/qa11x/node_modules/typescript");
} catch {
  ts = require("typescript");
}

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
const SRC_DIR = process.argv[2]
  ? resolve(process.cwd(), process.argv[2])
  : resolve(SCRIPT_DIR, "../mcp-server/src");
const FORBIDDEN_CALLS = new Set(["eval", "execSync", "spawnSync", "execFileSync"]);
const FORBIDDEN_IDENT_CALLS = new Set([
  "eval",
  "exec",
  "execSync",
  "spawnSync",
  "execFileSync",
]);
const CHILD_PROCESS_MODULES = new Set(["child_process", "node:child_process"]);
const FORBIDDEN_CHILD_PROCESS_IMPORTS = new Set([
  "exec",
  "execSync",
  "spawnSync",
  "execFileSync",
]);
const SHELL_OPTION_CALLS = new Set(["execFile", "spawn"]);

function collectTsFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectTsFiles(full));
    } else if (entry.name.endsWith(".ts")) {
      out.push(full);
    }
  }
  return out.sort();
}

function getPropertyNameText(nameNode) {
  if (
    ts.isIdentifier(nameNode) ||
    ts.isStringLiteral(nameNode) ||
    ts.isNoSubstitutionTemplateLiteral(nameNode)
  ) {
    return nameNode.text;
  }
  if (
    ts.isComputedPropertyName(nameNode) &&
    (ts.isStringLiteral(nameNode.expression) ||
      ts.isNoSubstitutionTemplateLiteral(nameNode.expression))
  ) {
    return nameNode.expression.text;
  }
  return null;
}

function checkImportDeclaration(node, report) {
  if (!ts.isStringLiteral(node.moduleSpecifier)) {
    return;
  }
  const modName = node.moduleSpecifier.text;
  if (!CHILD_PROCESS_MODULES.has(modName)) {
    return;
  }
  const namedBindings = node.importClause?.namedBindings;
  if (!namedBindings || !ts.isNamedImports(namedBindings)) {
    return;
  }
  for (const spec of namedBindings.elements) {
    const importedName = (spec.propertyName ?? spec.name).text;
    if (FORBIDDEN_CHILD_PROCESS_IMPORTS.has(importedName)) {
      report(
        spec,
        "no-forbidden-child-process-import",
        `Forbidden import '${importedName}' from '${modName}' in mcp-server/src.`,
      );
    }
  }
}

function checkShellOptionInCall(node, report) {
  const expr = node.expression;
  let calleeName = null;
  if (ts.isIdentifier(expr) && SHELL_OPTION_CALLS.has(expr.text)) {
    calleeName = expr.text;
  } else if (
    ts.isPropertyAccessExpression(expr) &&
    SHELL_OPTION_CALLS.has(expr.name.text)
  ) {
    calleeName = expr.name.text;
  }
  if (calleeName === null) {
    return;
  }
  for (const arg of node.arguments) {
    if (!ts.isObjectLiteralExpression(arg)) {
      continue;
    }
    for (const prop of arg.properties) {
      if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === "shell") {
        report(
          prop,
          "no-shell-option",
          `Forbidden non-false 'shell' option in '${calleeName}()' call.`,
        );
      } else if (
        ts.isPropertyAssignment(prop) &&
        getPropertyNameText(prop.name) === "shell" &&
        prop.initializer.kind !== ts.SyntaxKind.FalseKeyword
      ) {
        report(
          prop,
          "no-shell-option",
          `Forbidden non-false 'shell' option in '${calleeName}()' call.`,
        );
      }
    }
  }
}

function lintSourceFile(filePath) {
  const text = readFileSync(filePath, "utf-8");
  const sf = ts.createSourceFile(filePath, text, ts.ScriptTarget.ES2022, true);
  const violations = [];

  function report(node, rule, msg) {
    const pos = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    violations.push(`${filePath}:${pos.line + 1}:${pos.character + 1} [${rule}] ${msg}`);
  }

  function visit(node) {
    if (node.kind === ts.SyntaxKind.AnyKeyword) {
      report(node, "no-explicit-any", "Forbidden explicit 'any' type in mcp-server/src.");
    }
    if (ts.isImportDeclaration(node)) {
      checkImportDeclaration(node, report);
    }
    if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (ts.isIdentifier(expr) && FORBIDDEN_IDENT_CALLS.has(expr.text)) {
        report(node, "no-shell-or-eval", `Forbidden call '${expr.text}()' in mcp-server/src.`);
      } else if (ts.isPropertyAccessExpression(expr)) {
        const propName = expr.name.text;
        const recvText = expr.expression.getText(sf);
        if (
          FORBIDDEN_CALLS.has(propName) ||
          (propName === "exec" && /^(?:child_process|childProcess|cp)$/i.test(recvText))
        ) {
          report(node, "no-shell-or-eval", `Forbidden call '${recvText}.${propName}()' in mcp-server/src.`);
        }
      }
      checkShellOptionInCall(node, report);
    }
    if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "Function") {
      report(node, "no-new-func", "Forbidden dynamic Function constructor.");
    }
    ts.forEachChild(node, visit);
  }

  visit(sf);
  return violations;
}

const files = collectTsFiles(SRC_DIR);
const allViolations = files.flatMap(lintSourceFile);
if (allViolations.length > 0) {
  for (const v of allViolations) {
    process.stderr.write(`${v}\n`);
  }
  process.exit(1);
}
process.stdout.write(`lint-mcp-ts: PASS (${files.length} TypeScript files checked)\n`);
