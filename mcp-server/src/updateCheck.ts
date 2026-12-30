// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// REQ-092, REQ-093, REQ-110 / OPS-DEPLOY-GATE-01: SSRF-guarded offline-aware dual update check with IP pinning.

import { promises as dnsPromises } from "node:dns";
import type { IncomingMessage } from "node:http";
import {
  request as httpsRequest,
  type RequestOptions as HttpsRequestOptions,
} from "node:https";
import { isIP, isIPv4, isIPv6 } from "node:net";

export const PACKAGE_NAME = "@sinfallas/mcp-ops-11x";
export const PACKAGE_VERSION = "2.1.0";
export const PYPI_VERSION_NOT_INSTALLED = "not_installed";
export const PYPI_VERSION_UNKNOWN = "unknown";

export const NPM_REGISTRY_ORIGIN = "https://registry.npmjs.org";
export const NPM_PACKAGE_LATEST_PATH = "/@sinfallas/mcp-ops-11x/latest";
export const NPM_PACKAGE_LATEST_URL = `${NPM_REGISTRY_ORIGIN}${NPM_PACKAGE_LATEST_PATH}`;

export const PYPI_ORIGIN = "https://pypi.org";
export const PYPI_PACKAGE_JSON_PATH = "/pypi/ops-11x/json";
export const PYPI_PACKAGE_JSON_URL = `${PYPI_ORIGIN}${PYPI_PACKAGE_JSON_PATH}`;

export const MAX_NPM_REGISTRY_BYTES = 64 * 1024;
export const MAX_PYPI_REGISTRY_BYTES = 512 * 1024;
export const MIN_REGISTRY_TIMEOUT_MS = 10;
export const DEFAULT_REGISTRY_TIMEOUT_MS = 5_000;
export const MAX_REGISTRY_TIMEOUT_MS = 30_000;

export const RECOMMENDED_NPM_UPGRADE_CMD =
  "npx -y @sinfallas/mcp-ops-11x@latest upgrade";
export const RECOMMENDED_PYPI_UPGRADE_CMD =
  "uv tool upgrade ops-11x || pip install -U ops-11x";

export interface PinnedDnsRecord {
  readonly address: string;
  readonly family: 4 | 6;
}

export type DnsLookupAllFn = (
  hostname: string,
) => Promise<readonly { readonly address: string; readonly family?: number }[]>;

export type PinnedHttpsRequestFn = typeof httpsRequest;

export interface UpdateCheckResult {
  readonly status:
    | "up_to_date"
    | "update_available"
    | "not_installed"
    | "unknown"
    | "error"
    | "skipped_offline";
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
  readonly httpsRequestFn?: PinnedHttpsRequestFn;
}

export interface ProbeRegistryOptions {
  readonly offline: boolean;
  readonly currentVersion?: string;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly httpsRequestFn?: PinnedHttpsRequestFn;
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
const REDACT_TOKEN_RE = /\b(?:pypi-|npm_|ghp_|glpat-|glrt-|hf_)[A-Za-z0-9_-]{8,}/gi;
const REDACT_URL_USERINFO_RE = /\b([a-z][a-z0-9+.-]*:\/\/)[^/\s"'${}]+@/gi;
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

function isBlockedIpv4Uint32(val: number): boolean {
  const u32 = val >>> 0;
  return BLOCKED_IPV4_BLOCKS.some((b) => ((u32 & b.mask) >>> 0) === b.network);
}

function isBlockedIpv4(ip: string): boolean {
  return isBlockedIpv4Uint32(ipv4ToUint32(ip));
}

function parseIpv6GroupList(raw: string): number[] | null {
  if (raw === "") {
    return [];
  }
  const parts = raw.split(":");
  const out: number[] = [];
  for (let i = 0; i < parts.length; i += 1) {
    const token = parts[i];
    if (i === parts.length - 1 && token.includes(".") && isIPv4(token)) {
      const v4 = ipv4ToUint32(token);
      out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      continue;
    }
    if (!/^[0-9a-f]{1,4}$/.test(token)) {
      return null;
    }
    out.push(Number.parseInt(token, 16));
  }
  return out;
}

function parseIpv6Hextets(rawIp: string): readonly number[] | null {
  const clean = rawIp.toLowerCase();
  const halves = clean.split("::");
  if (halves.length > 2) {
    return null;
  }
  const left = parseIpv6GroupList(halves[0]);
  if (left === null) {
    return null;
  }
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseIpv6GroupList(halves[1]);
  if (right === null || left.length + right.length >= 8) {
    return null;
  }
  const missing = 8 - left.length - right.length;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isAllZeroRange(h: readonly number[], count: number): boolean {
  for (let i = 0; i < count; i += 1) {
    if (h[i] !== 0) return false;
  }
  return true;
}

function isBlockedGlobalUnicastIpv6(h: readonly number[]): boolean {
  if (h[0] === 0x2002) {
    return isBlockedIpv4Uint32(((h[1] << 16) | h[2]) >>> 0);
  }
  if (h[0] === 0x3fff && (h[1] & 0xf000) === 0) {
    return true;
  }
  if (h[0] !== 0x2001) {
    return false;
  }
  if (h[1] === 0x0000) {
    const serverV4 = ((h[2] << 16) | h[3]) >>> 0;
    const clientV4 = (~((h[6] << 16) | h[7])) >>> 0;
    return isBlockedIpv4Uint32(serverV4) || isBlockedIpv4Uint32(clientV4);
  }
  if (h[1] === 0x0002 && h[2] === 0x0000) {
    return true;
  }
  return (
    h[1] === 0x0db8 ||
    (h[1] & 0xfff0) === 0x0010 ||
    (h[1] & 0xfff0) === 0x0020
  );
}

function isBlockedIpv6(rawIp: string): boolean {
  const hextets = parseIpv6Hextets(rawIp);
  if (hextets === null) {
    return true;
  }
  // Allow only public ::ffff:0:0/96 or IANA Global Unicast 2000::/3 (blocks RFC 2765 ::ffff:0:0:0/96 & non-public ranges).
  if (isAllZeroRange(hextets, 5) && hextets[5] === 0xffff) {
    return isBlockedIpv4Uint32(((hextets[6] << 16) | hextets[7]) >>> 0);
  }
  if ((hextets[0] & 0xe000) !== 0x2000) {
    return true;
  }
  return isBlockedGlobalUnicastIpv6(hextets);
}

export function isBlockedNonPublicIp(rawIp: string): boolean {
  const trimmed = rawIp.trim();
  if (trimmed.includes("%")) {
    return true;
  }
  if (isIPv4(trimmed)) {
    return isBlockedIpv4(trimmed);
  }
  if (isIPv6(trimmed)) {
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

function assertParsedHttpsUrlAllowed(
  parsed: URL,
  allowedHost: string,
  allowedPath: string,
): URL {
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
  return assertParsedHttpsUrlAllowed(parsed, allowedHost, allowedPath);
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
    .replace(REDACT_URL_USERINFO_RE, "$1[REDACTED]@")
    .replace(REDACT_SECRET_RE, "$1 [REDACTED]")
    .replace(REDACT_TOKEN_RE, "[REDACTED]")
    .slice(0, 200);
}

/* node:coverage disable */
async function defaultDnsLookup(
  hostname: string,
): Promise<readonly { readonly address: string; readonly family?: number }[]> {
  return dnsPromises.lookup(hostname, { all: true });
}
/* node:coverage enable */

function clampTimeoutMs(timeoutMs: number): number {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return DEFAULT_REGISTRY_TIMEOUT_MS;
  }
  return Math.min(
    MAX_REGISTRY_TIMEOUT_MS,
    Math.max(MIN_REGISTRY_TIMEOUT_MS, Math.floor(timeoutMs)),
  );
}

async function resolvePublicPinnedRecords(
  hostname: string,
  lookupFn: DnsLookupAllFn,
): Promise<readonly PinnedDnsRecord[]> {
  const records = await lookupFn(hostname);
  if (records.length === 0 || records.some((r) => isBlockedNonPublicIp(r.address))) {
    throw new Error(`SSRF_BLOCKED: DNS for '${hostname}' resolved to a blocked IP.`);
  }
  return records.map((r) => {
    const trimmed = r.address.trim();
    const family: 4 | 6 = isIPv6(trimmed) ? 6 : 4;
    return { address: trimmed, family };
  });
}

async function readBoundedBody(response: Response, maxBytes: number): Promise<string> {
  const contentLen = Number(response.headers.get("content-length") ?? "0");
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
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
      await reader.cancel().catch(() => undefined);
      throw new Error(`RESPONSE_TOO_LARGE: External response exceeded ${maxBytes} bytes.`);
    }
    chunks.push(step.value);
  }
}

export interface HttpStepResult {
  readonly status: number;
  readonly location: string | null;
  readonly body: string;
}

export interface PinnedHttpsStepOptions {
  readonly url: URL;
  readonly pinnedRecords: readonly PinnedDnsRecord[];
  readonly timeoutMs: number;
  readonly maxBytes: number;
  readonly requestFn: PinnedHttpsRequestFn;
}

type PinnedLookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | readonly PinnedDnsRecord[],
  family?: number,
) => void;

type PinnedLookupOptions = { readonly all?: boolean } | number | null | undefined;

function createPinnedLookup(
  records: readonly PinnedDnsRecord[],
): NonNullable<HttpsRequestOptions["lookup"]> {
  const primary = records[0];
  const lookup = (
    _hostname: string,
    lookupOpts: PinnedLookupOptions,
    cb: PinnedLookupCallback,
  ): void => {
    const wantsAll =
      typeof lookupOpts === "object" &&
      lookupOpts !== null &&
      Boolean(lookupOpts.all);
    process.nextTick(() => {
      if (wantsAll) {
        cb(
          null,
          records.map((r) => ({ address: r.address, family: r.family })),
        );
        return;
      }
      cb(null, primary.address, primary.family);
    });
  };
  return lookup as unknown as NonNullable<HttpsRequestOptions["lookup"]>;
}

function resolveRedirectUrl(location: string, currentUrl: URL): string {
  try {
    return new URL(location, currentUrl).toString();
  } catch {
    throw new Error("SSRF_BLOCKED: Malformed redirect Location header.");
  }
}

function handlePinnedResponse(
  res: IncomingMessage,
  maxBytes: number,
  settleOk: (result: HttpStepResult) => void,
  settleErr: (err: Error) => void,
): void {
  const status = res.statusCode ?? 0;
  const rawLoc = res.headers.location;
  const location = typeof rawLoc === "string" ? rawLoc : null;
  if (REDIRECT_STATUSES.has(status)) {
    res.resume();
    settleOk({ status, location, body: "" });
    return;
  }
  const contentLen = Number(res.headers["content-length"] ?? "0");
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    settleErr(
      new Error(`RESPONSE_TOO_LARGE: External response exceeded ${maxBytes} bytes.`),
    );
    res.destroy();
    return;
  }
  const chunks: Buffer[] = [];
  let total = 0;
  res.on("data", (chunk: Buffer | string) => {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      settleErr(
        new Error(`RESPONSE_TOO_LARGE: External response exceeded ${maxBytes} bytes.`),
      );
      res.destroy();
      return;
    }
    chunks.push(buf);
  });
  res.on("end", () => {
    settleOk({
      status,
      location,
      body: Buffer.concat(chunks).toString("utf8"),
    });
  });
  res.on("close", () => {
    settleErr(new Error("External registry response closed prematurely before end."));
  });
  res.on("error", (err: Error) => settleErr(err));
}

export function pinnedHttpsStep(
  opts: PinnedHttpsStepOptions,
): Promise<HttpStepResult> {
  if (opts.pinnedRecords.length === 0) {
    return Promise.reject(
      new Error(`SSRF_BLOCKED: No pinned DNS records for '${opts.url.hostname}'.`),
    );
  }
  const boundedTimeoutMs = clampTimeoutMs(opts.timeoutMs);
  const port = opts.url.port ? Number(opts.url.port) : 443;
  return new Promise((resolvePromise, rejectPromise) => {
    let settled = false;
    const settleOk = (result: HttpStepResult): void => {
      if (!settled) {
        settled = true;
        resolvePromise(result);
      }
    };
    const settleErr = (err: Error): void => {
      if (!settled) {
        settled = true;
        rejectPromise(err);
      }
    };
    const req = opts.requestFn(
      {
        hostname: opts.url.hostname,
        port,
        path: `${opts.url.pathname}${opts.url.search}`,
        method: "GET",
        servername: opts.url.hostname,
        rejectUnauthorized: true,
        agent: false,
        timeout: boundedTimeoutMs,
        signal: AbortSignal.timeout(boundedTimeoutMs),
        headers: {
          "user-agent": `mcp-ops-11x/${PACKAGE_VERSION}`,
          accept: "application/json",
        },
        lookup: createPinnedLookup(opts.pinnedRecords),
      },
      (res) => handlePinnedResponse(res, opts.maxBytes, settleOk, settleErr),
    );
    req.on("timeout", () => {
      req.destroy(new Error("External registry request timed out."));
    });
    req.on("error", (err: Error) => settleErr(err));
    req.end();
  });
}

async function fetchStepWithMock(
  url: URL,
  timeoutMs: number,
  maxBytes: number,
  fetchImpl: typeof fetch,
): Promise<HttpStepResult> {
  const response = await fetchImpl(url.toString(), {
    method: "GET",
    headers: {
      "user-agent": `mcp-ops-11x/${PACKAGE_VERSION}`,
      accept: "application/json",
    },
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutMs),
  });
  const location = response.headers.get("location");
  if (REDIRECT_STATUSES.has(response.status)) {
    await response.body?.cancel().catch(() => undefined);
    return { status: response.status, location, body: "" };
  }
  const body = await readBoundedBody(response, maxBytes);
  return { status: response.status, location, body };
}

async function executeFetchStep(
  url: URL,
  pinnedRecords: readonly PinnedDnsRecord[],
  timeoutMs: number,
  options: RegistryFetchOptions,
): Promise<HttpStepResult> {
  const maxBytes = options.maxBytes ?? MAX_NPM_REGISTRY_BYTES;
  if (options.fetchFn) {
    return fetchStepWithMock(url, timeoutMs, maxBytes, options.fetchFn);
  }
  return pinnedHttpsStep({
    url,
    pinnedRecords,
    timeoutMs,
    maxBytes,
    requestFn: options.httpsRequestFn ?? httpsRequest,
  });
}

export async function safeRegistryFetch(
  initialUrl: URL,
  options: RegistryFetchOptions = {},
): Promise<{ readonly status: number; readonly body: string }> {
  const timeoutMs = clampTimeoutMs(
    options.timeoutMs ?? DEFAULT_REGISTRY_TIMEOUT_MS,
  );
  const maxRedirects = options.maxRedirects ?? 1;
  const lookupFn = options.dnsLookupFn ?? defaultDnsLookup;

  let currentUrl = initialUrl;
  let redirectsLeft = maxRedirects;
  for (;;) {
    const pinnedRecords = await resolvePublicPinnedRecords(
      currentUrl.hostname,
      lookupFn,
    );
    const step = await executeFetchStep(
      currentUrl,
      pinnedRecords,
      timeoutMs,
      options,
    );
    if (REDIRECT_STATUSES.has(step.status)) {
      if (redirectsLeft <= 0 || !step.location || !options.allowedRedirectValidator) {
        throw new Error("SSRF_BLOCKED: Disallowed or excessive external redirect.");
      }
      currentUrl = options.allowedRedirectValidator(
        resolveRedirectUrl(step.location, currentUrl),
      );
      redirectsLeft -= 1;
      continue;
    }
    return { status: step.status, body: step.body };
  }
}

function normalizePypiCurrentVersion(raw: string | undefined): string {
  if (raw === undefined) {
    return PYPI_VERSION_NOT_INSTALLED;
  }
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed === PYPI_VERSION_NOT_INSTALLED) {
    return PYPI_VERSION_NOT_INSTALLED;
  }
  if (parseStrictSemver(trimmed) === null) {
    return PYPI_VERSION_UNKNOWN;
  }
  return trimmed;
}

function buildComparison(
  currentVersion: string,
  latestVersion: string,
  upgradeCommand: string,
): UpdateCheckResult {
  if (currentVersion === PYPI_VERSION_NOT_INSTALLED) {
    return {
      status: "not_installed",
      current_version: currentVersion,
      latest_version: latestVersion,
      update_available: false,
      upgrade_command: upgradeCommand,
    };
  }
  if (parseStrictSemver(currentVersion) === null) {
    return {
      status: "unknown",
      current_version: currentVersion,
      latest_version: latestVersion,
      update_available: false,
      upgrade_command: upgradeCommand,
    };
  }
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
      httpsRequestFn: opts.httpsRequestFn,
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
  const currentVersion = normalizePypiCurrentVersion(opts.currentVersion);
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
      httpsRequestFn: opts.httpsRequestFn,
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
  const pypiCurrent = normalizePypiCurrentVersion(opts.pypiCurrentVersion);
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
    version_drift_local:
      parseStrictSemver(pypiCurrent) === null || npmCurrent !== pypiCurrent,
  };
}
