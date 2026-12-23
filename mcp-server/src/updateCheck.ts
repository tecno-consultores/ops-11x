// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-092, REQ-093 / OPS-DEPLOY-GATE-01: SSRF-guarded offline-aware dual update check (npm + PyPI).

import { promises as dnsPromises } from "node:dns";
import { isIP, isIPv4, isIPv6 } from "node:net";

export const PACKAGE_NAME = "@sinfallas/mcp-ops-11x";
export const PACKAGE_VERSION = "1.1.2";
export const PYPI_PACKAGE_NAME = "ops-11x";

export const NPM_REGISTRY_ORIGIN = "https://registry.npmjs.org";
export const NPM_PACKAGE_LATEST_PATH = "/@sinfallas/mcp-ops-11x/latest";
export const NPM_PACKAGE_LATEST_URL = `${NPM_REGISTRY_ORIGIN}${NPM_PACKAGE_LATEST_PATH}`;

export const PYPI_ORIGIN = "https://pypi.org";
export const PYPI_PACKAGE_JSON_PATH = "/pypi/ops-11x/json";
export const PYPI_PACKAGE_JSON_URL = `${PYPI_ORIGIN}${PYPI_PACKAGE_JSON_PATH}`;

export const MAX_NPM_REGISTRY_BYTES = 64 * 1024;
export const MAX_PYPI_REGISTRY_BYTES = 128 * 1024;
export const DEFAULT_REGISTRY_TIMEOUT_MS = 5_000;

export const RECOMMENDED_NPM_UPGRADE_CMD =
  "npx -y @sinfallas/mcp-ops-11x@latest upgrade";
export const RECOMMENDED_PYPI_UPGRADE_CMD =
  "uv tool upgrade ops-11x || pip install -U ops-11x";

export type DnsLookupAllFn = (
  hostname: string,
) => Promise<readonly { readonly address: string }[]>;

export interface UpdateCheckResult {
  readonly status: "up_to_date" | "update_available" | "error" | "skipped_offline";
  readonly current_version: string;
  readonly latest_version?: string;
  readonly update_available: boolean;
  readonly upgrade_command?: string;
  readonly error?: string;
}

export interface DualUpdateCheckResult {
  readonly npm: UpdateCheckResult;
  readonly pypi: UpdateCheckResult;
  readonly any_update_available: boolean;
  readonly version_drift_local: boolean;
}

export interface RegistryFetchOptions {
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly maxRedirects?: number;
  readonly allowedRedirectValidator?: (rawUrl: string) => URL;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
}

export interface ProbeRegistryOptions {
  readonly offline: boolean;
  readonly currentVersion?: string;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
}

export interface ProbeDualUpdateOptions {
  readonly offline: boolean;
  readonly npmCurrentVersion?: string;
  readonly pypiCurrentVersion?: string;
  readonly npmFetchFn?: typeof fetch;
  readonly npmDnsLookupFn?: DnsLookupAllFn;
  readonly pypiFetchFn?: typeof fetch;
  readonly pypiDnsLookupFn?: DnsLookupAllFn;
}

const STRICT_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const REDACT_SECRET_RE = /\b(Bearer)\s+[A-Za-z0-9._~+/=-]{8,}/gi;
const REDACT_TOKEN_RE = /\b(?:pypi-|npm_|ghp_|glpat-)[A-Za-z0-9_-]{8,}/gi;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

interface Ipv4PrefixBlock {
  readonly network: number;
  readonly mask: number;
}

function cidrMask(bits: number): number {
  return (~0 << (32 - bits)) >>> 0;
}

const BLOCKED_IPV4_BLOCKS: readonly Ipv4PrefixBlock[] = Object.freeze([
  { network: 0x00000000, mask: cidrMask(8) },
  { network: 0x0a000000, mask: cidrMask(8) },
  { network: 0x64400000, mask: cidrMask(10) },
  { network: 0x7f000000, mask: cidrMask(8) },
  { network: 0xa9fe0000, mask: cidrMask(16) },
  { network: 0xac100000, mask: cidrMask(12) },
  { network: 0xc0000000, mask: cidrMask(24) },
  { network: 0xc0000200, mask: cidrMask(24) },
  { network: 0xc0a80000, mask: cidrMask(16) },
  { network: 0xc6120000, mask: cidrMask(15) },
  { network: 0xc6336400, mask: cidrMask(24) },
  { network: 0xcb007100, mask: cidrMask(24) },
  { network: 0xe0000000, mask: cidrMask(4) },
  { network: 0xf0000000, mask: cidrMask(4) },
]);

function ipv4ToUint32(ip: string): number {
  let acc = 0;
  for (const part of ip.split(".")) {
    acc = acc * 256 + Number.parseInt(part, 10);
  }
  return acc >>> 0;
}

function isBlockedIpv4(ip: string): boolean {
  const val = ipv4ToUint32(ip);
  return BLOCKED_IPV4_BLOCKS.some((b) => ((val & b.mask) >>> 0) === b.network);
}

function isBlockedIpv6(rawIp: string): boolean {
  const zoneIdx = rawIp.indexOf("%");
  const normalized = (zoneIdx === -1 ? rawIp : rawIp.slice(0, zoneIdx)).toLowerCase();
  if (normalized === "::" || normalized === "::1") {
    return true;
  }
  const v4Mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(normalized);
  if (v4Mapped !== null) {
    return isBlockedIpv4(v4Mapped[1]);
  }
  if (
    normalized.startsWith("fc") ||
    normalized.startsWith("fd") ||
    normalized.startsWith("fe8") ||
    normalized.startsWith("fe9") ||
    normalized.startsWith("fea") ||
    normalized.startsWith("feb") ||
    normalized.startsWith("ff") ||
    normalized.startsWith("64:ff9b:") ||
    normalized.startsWith("2001:db8:")
  ) {
    return true;
  }
  return false;
}

export function isBlockedNonPublicIp(rawIp: string): boolean {
  const trimmed = rawIp.trim();
  if (isIPv4(trimmed)) {
    return isBlockedIpv4(trimmed);
  }
  const zoneIdx = trimmed.indexOf("%");
  const stripped = zoneIdx === -1 ? trimmed : trimmed.slice(0, zoneIdx);
  if (isIPv6(stripped)) {
    return isBlockedIpv6(trimmed);
  }
  return true;
}

export function isOfflineEnv(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  const opsOff = env.OPS11X_OFFLINE?.trim().toLowerCase();
  const qaOff = env.QA_OFFLINE?.trim().toLowerCase();
  return opsOff === "true" || opsOff === "1" || qaOff === "true" || qaOff === "1";
}

function decodeUpToThreeTimes(raw: string): string {
  let current = raw;
  for (let i = 0; i < 3; i += 1) {
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      throw new Error("SSRF_BLOCKED: Malformed percent-encoding in external URL.");
    }
    if (next === current) {
      return current;
    }
    current = next;
  }
  return current;
}

function extractRawPath(candidate: string): string {
  const schemeIdx = candidate.indexOf("://");
  if (schemeIdx === -1) {
    return candidate.split(/[?#]/, 1)[0] ?? candidate;
  }
  const pathStart = candidate.indexOf("/", schemeIdx + 3);
  return pathStart === -1 ? "/" : (candidate.slice(pathStart).split(/[?#]/, 1)[0] ?? "/");
}

function assertCleanExactHttpsUrl(
  rawUrl: string,
  allowedHost: string,
  allowedPath: string,
): URL {
  const candidate = rawUrl.trim();
  if (candidate.length === 0 || CONTROL_CHAR_RE.test(candidate) || candidate.includes("\\")) {
    throw new Error("SSRF_BLOCKED: External URL contains forbidden characters.");
  }
  const decodedPath = decodeUpToThreeTimes(extractRawPath(candidate)).normalize("NFKC");
  if (
    decodedPath.includes("\\") ||
    CONTROL_CHAR_RE.test(decodedPath) ||
    decodedPath.split("/").some((seg) => seg === "." || seg === "..")
  ) {
    throw new Error("SSRF_BLOCKED: Path traversal detected in external URL.");
  }
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("SSRF_BLOCKED: Invalid external URL.");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("SSRF_BLOCKED: Only HTTPS is permitted for external registry checks.");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new Error("SSRF_BLOCKED: Userinfo credentials are forbidden in external URLs.");
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    throw new Error("SSRF_BLOCKED: Only standard HTTPS port 443 is permitted.");
  }
  const host = parsed.hostname.toLowerCase();
  if (
    isIP(host) !== 0 ||
    host !== allowedHost ||
    parsed.pathname !== allowedPath ||
    parsed.search !== "" ||
    parsed.hash !== ""
  ) {
    throw new Error(
      `SSRF_BLOCKED: External URL '${parsed.origin}${parsed.pathname}' is outside the allowlist.`,
    );
  }
  return parsed;
}

export function assertAllowedNpmRegistryUrl(
  rawUrl: string = NPM_PACKAGE_LATEST_URL,
): URL {
  return assertCleanExactHttpsUrl(
    rawUrl,
    "registry.npmjs.org",
    NPM_PACKAGE_LATEST_PATH,
  );
}

export function assertAllowedPypiUrl(rawUrl: string = PYPI_PACKAGE_JSON_URL): URL {
  return assertCleanExactHttpsUrl(rawUrl, "pypi.org", PYPI_PACKAGE_JSON_PATH);
}

export function parseStrictSemver(raw: string): readonly [number, number, number] | null {
  const match = STRICT_SEMVER_RE.exec(raw.trim());
  if (match === null) {
    return null;
  }
  return [
    Number.parseInt(match[1], 10),
    Number.parseInt(match[2], 10),
    Number.parseInt(match[3], 10),
  ];
}

export function isNewerSemver(latest: string, current: string): boolean {
  const latestTuple = parseStrictSemver(latest);
  const currentTuple = parseStrictSemver(current);
  if (latestTuple === null || currentTuple === null) {
    return false;
  }
  for (let i = 0; i < 3; i += 1) {
    const diff = latestTuple[i] - currentTuple[i];
    if (diff !== 0) {
      return diff > 0;
    }
  }
  return false;
}

function redactErrorText(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return raw
    .replace(REDACT_SECRET_RE, "$1 [REDACTED]")
    .replace(REDACT_TOKEN_RE, "[REDACTED]")
    .slice(0, 200);
}

/* node:coverage disable */
async function defaultDnsLookup(
  hostname: string,
): Promise<readonly { readonly address: string }[]> {
  return dnsPromises.lookup(hostname, { all: true });
}
/* node:coverage enable */

async function assertPublicDns(hostname: string, lookupFn: DnsLookupAllFn): Promise<void> {
  const records = await lookupFn(hostname);
  if (records.length === 0 || records.some((r) => isBlockedNonPublicIp(r.address))) {
    throw new Error(`SSRF_BLOCKED: DNS for '${hostname}' resolved to a blocked IP.`);
  }
}

async function readBoundedBody(response: Response, maxBytes: number): Promise<string> {
  const contentLen = Number(response.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    throw new Error(`RESPONSE_TOO_LARGE: External response exceeded ${maxBytes} bytes.`);
  }
  if (!response.body) {
    return "";
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const step = await reader.read();
    if (step.done) {
      return Buffer.concat(chunks).toString("utf8");
    }
    total += step.value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new Error(`RESPONSE_TOO_LARGE: External response exceeded ${maxBytes} bytes.`);
    }
    chunks.push(step.value);
  }
}

export async function safeRegistryFetch(
  initialUrl: URL,
  options: RegistryFetchOptions = {},
): Promise<{ readonly status: number; readonly body: string }> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_REGISTRY_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? MAX_NPM_REGISTRY_BYTES;
  const maxRedirects = options.maxRedirects ?? 1;
  const fetchImpl = options.fetchFn ?? fetch;
  const lookupFn = options.dnsLookupFn ?? defaultDnsLookup;

  let currentUrl = initialUrl;
  let redirectsLeft = maxRedirects;
  for (;;) {
    await assertPublicDns(currentUrl.hostname, lookupFn);
    const response = await fetchImpl(currentUrl.toString(), {
      method: "GET",
      headers: {
        "user-agent": `mcp-ops-11x/${PACKAGE_VERSION}`,
        accept: "application/json",
      },
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (REDIRECT_STATUSES.has(response.status)) {
      const location = response.headers.get("location");
      if (redirectsLeft <= 0 || !location || !options.allowedRedirectValidator) {
        throw new Error("SSRF_BLOCKED: Disallowed or excessive external redirect.");
      }
      await response.body?.cancel().catch(() => undefined);
      currentUrl = options.allowedRedirectValidator(
        new URL(location, currentUrl).toString(),
      );
      redirectsLeft -= 1;
      continue;
    }
    const body = await readBoundedBody(response, maxBytes);
    return { status: response.status, body };
  }
}

function buildComparison(
  currentVersion: string,
  latestVersion: string,
  upgradeCommand: string,
): UpdateCheckResult {
  if (isNewerSemver(latestVersion, currentVersion)) {
    return {
      status: "update_available",
      current_version: currentVersion,
      latest_version: latestVersion,
      update_available: true,
      upgrade_command: upgradeCommand,
    };
  }
  return {
    status: "up_to_date",
    current_version: currentVersion,
    latest_version: latestVersion,
    update_available: false,
  };
}

function buildErrorResult(currentVersion: string, err: unknown): UpdateCheckResult {
  return {
    status: "error",
    current_version: currentVersion,
    update_available: false,
    error: redactErrorText(err),
  };
}

function parseJsonObject(body: string): Readonly<Record<string, unknown>> | null {
  try {
    const parsed: unknown = JSON.parse(body);
    return typeof parsed === "object" && parsed !== null
      ? (parsed as Readonly<Record<string, unknown>>)
      : null;
  } catch {
    return null;
  }
}

export async function probeNpmUpdateCheck(
  opts: ProbeRegistryOptions,
): Promise<UpdateCheckResult> {
  const currentVersion = opts.currentVersion ?? PACKAGE_VERSION;
  if (opts.offline) {
    return {
      status: "skipped_offline",
      current_version: currentVersion,
      update_available: false,
    };
  }
  try {
    const res = await safeRegistryFetch(assertAllowedNpmRegistryUrl(), {
      maxBytes: MAX_NPM_REGISTRY_BYTES,
      allowedRedirectValidator: assertAllowedNpmRegistryUrl,
      fetchFn: opts.fetchFn,
      dnsLookupFn: opts.dnsLookupFn,
    });
    if (res.status !== 200) {
      return buildErrorResult(currentVersion, `npm registry returned HTTP ${res.status}`);
    }
    const parsed = parseJsonObject(res.body);
    const version = parsed?.version;
    if (typeof version !== "string" || parseStrictSemver(version) === null) {
      return buildErrorResult(currentVersion, "Invalid npm registry version metadata.");
    }
    return buildComparison(currentVersion, version.trim(), RECOMMENDED_NPM_UPGRADE_CMD);
  } catch (err) {
    return buildErrorResult(currentVersion, err);
  }
}

export async function probePypiUpdateCheck(
  opts: ProbeRegistryOptions,
): Promise<UpdateCheckResult> {
  const currentVersion = opts.currentVersion ?? PACKAGE_VERSION;
  if (opts.offline) {
    return {
      status: "skipped_offline",
      current_version: currentVersion,
      update_available: false,
    };
  }
  try {
    const res = await safeRegistryFetch(assertAllowedPypiUrl(), {
      maxBytes: MAX_PYPI_REGISTRY_BYTES,
      allowedRedirectValidator: assertAllowedPypiUrl,
      fetchFn: opts.fetchFn,
      dnsLookupFn: opts.dnsLookupFn,
    });
    if (res.status !== 200) {
      return buildErrorResult(currentVersion, `PyPI registry returned HTTP ${res.status}`);
    }
    const parsed = parseJsonObject(res.body);
    const info =
      typeof parsed?.info === "object" && parsed.info !== null
        ? (parsed.info as Readonly<Record<string, unknown>>)
        : null;
    const version = info?.version;
    if (typeof version !== "string" || parseStrictSemver(version) === null) {
      return buildErrorResult(currentVersion, "Invalid PyPI registry version metadata.");
    }
    return buildComparison(currentVersion, version.trim(), RECOMMENDED_PYPI_UPGRADE_CMD);
  } catch (err) {
    return buildErrorResult(currentVersion, err);
  }
}

export async function probeDualUpdateCheck(
  opts: ProbeDualUpdateOptions,
): Promise<DualUpdateCheckResult> {
  const npmCurrent = opts.npmCurrentVersion ?? PACKAGE_VERSION;
  const pypiCurrent = opts.pypiCurrentVersion ?? PACKAGE_VERSION;
  const [npm, pypi] = await Promise.all([
    probeNpmUpdateCheck({
      offline: opts.offline,
      currentVersion: npmCurrent,
      fetchFn: opts.npmFetchFn,
      dnsLookupFn: opts.npmDnsLookupFn,
    }),
    probePypiUpdateCheck({
      offline: opts.offline,
      currentVersion: pypiCurrent,
      fetchFn: opts.pypiFetchFn,
      dnsLookupFn: opts.pypiDnsLookupFn,
    }),
  ]);
  return {
    npm,
    pypi,
    any_update_available: npm.update_available || pypi.update_available,
    version_drift_local: npmCurrent !== pypiCurrent,
  };
}
