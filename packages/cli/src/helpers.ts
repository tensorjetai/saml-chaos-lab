import { randomBytes } from "node:crypto";
import { lookup } from "node:dns/promises";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { dirname, resolve } from "node:path";
import {
  createProjectCertificates,
  decryptPrivateKey,
  generateMetadata,
  type SignMode,
  type SigningMaterial,
} from "@saml-chaos/saml-core";
import { normalizeExactUrl, verifyDestination } from "@saml-chaos/target-safety";
import safeRegex from "safe-regex2";
import { z } from "zod";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

/**
 * Compile a user-supplied regular expression only when it is both syntactically
 * valid and free of catastrophic backtracking (ReDoS) patterns.
 */
export function parseSafeRegex(pattern: string, errorCode: string): RegExp {
  let compiled: RegExp;
  try {
    compiled = new RegExp(pattern);
  } catch {
    throw new Error(errorCode);
  }
  if (!safeRegex(pattern)) throw new Error(errorCode);
  return compiled;
}

export interface RunnerState {
  port: number;
  projectId: string;
  entityId: string;
  ssoUrl: string;
  current: SigningMaterial;
  next: SigningMaterial;
}

export interface ScenarioCheckResult {
  scenarioId: string;
  catalogVersion: string;
  status: "passed" | "failed" | "inconclusive" | "blocked" | "error";
  expectedOutcome: string;
  observedUrl?: string;
  httpStatus?: number;
  signal: string;
  issuedAt?: string;
  notBefore?: string;
  notOnOrAfter?: string;
  correlationId: string;
  durationMs: number;
  retryCount: number;
  evidenceRefs: string[];
  remediation: string;
  fingerprint: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  cveRefs: string[];
}

export async function pinTargetUrls(urls: string[]) {
  const pinned = new Map<string, string[]>();
  const resolveHost = async (hostname: string) =>
    (await lookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address);
  for (const value of urls) {
    const normalized = normalizeExactUrl(value, true);
    const hostname = new URL(normalized).hostname.toLowerCase();
    const decision = await verifyDestination({
      candidateUrl: normalized,
      verifiedUrl: normalized,
      resolve: resolveHost,
      ...(pinned.has(hostname) ? { previousAddresses: pinned.get(hostname)! } : {}),
      allowLocal: true,
    });
    if (!decision.allowed || !decision.addresses?.length) {
      throw new Error(`blocked_target:${decision.reason ?? "unknown"}`);
    }
    const loopback = decision.addresses.find((address) => address === "127.0.0.1");
    pinned.set(
      hostname,
      loopback
        ? [loopback, ...decision.addresses.filter((address) => address !== loopback)]
        : decision.addresses,
    );
  }
  return pinned;
}

export function parseOptions(args: string[]): Record<string, string | boolean> {
  const options: Record<string, string | boolean> = Object.create(null);
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (!arg.startsWith("--")) throw new Error(`unexpected_argument:${arg}`);
    const key = arg.slice(2);
    if (FORBIDDEN_KEYS.has(key)) throw new Error(`unexpected_argument:--${key}`);
    if (["help", "ignore-https-errors"].includes(key)) {
      options[key] = true;
      continue;
    }
    const value = args[index + 1];
    if (!value || value.startsWith("--")) throw new Error(`missing_option_value:${key}`);
    options[key] = value;
    index += 1;
  }
  return options;
}

/**
 * Extract repeated `--<flag> <value>` occurrences from raw argv before
 * `parseOptions` runs, validating missing or dash-prefixed values identically.
 */
export function extractMultiOption(
  args: string[],
  flag: string,
): { rest: string[]; values: string[] } {
  if (FORBIDDEN_KEYS.has(flag)) throw new Error(`unexpected_argument:--${flag}`);
  const rest: string[] = [];
  const values: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (arg !== `--${flag}`) {
      rest.push(arg);
      continue;
    }
    const value = args[index + 1];
    if (!value || value.startsWith("--")) throw new Error(`missing_option_value:${flag}`);
    values.push(value);
    index += 1;
  }
  return { rest, values };
}

export function parseAttributes(
  values?: string[] | string | Record<string, string | string[]>,
): Record<string, string[]> {
  if (values === undefined) return { role: ["saml-chaos-lab"] };
  const entries: [string, string][] = Array.isArray(values)
    ? values.map((entry) => {
        const separator = entry.indexOf("=");
        const key = separator === -1 ? "" : entry.slice(0, separator);
        const value = separator === -1 ? "" : entry.slice(separator + 1);
        if (!key) throw new Error(`invalid_attribute:${entry}`);
        if (FORBIDDEN_KEYS.has(key)) throw new Error(`invalid_attribute:${key}`);
        return [key, value];
      })
    : typeof values === "string"
      ? (() => {
          const separator = values.indexOf("=");
          const key = separator === -1 ? "" : values.slice(0, separator);
          const value = separator === -1 ? "" : values.slice(separator + 1);
          if (!key) throw new Error(`invalid_attribute:${values}`);
          if (FORBIDDEN_KEYS.has(key)) throw new Error(`invalid_attribute:${key}`);
          return [[key, value]];
        })()
      : Object.entries(values).flatMap(([key, value]) => {
          if (FORBIDDEN_KEYS.has(key)) throw new Error(`invalid_attribute:${key}`);
          return (Array.isArray(value) ? value : [value]).map(
            (entry) => [key, entry] as [string, string],
          );
        });
  const attributes: Record<string, string[]> = Object.create(null);
  for (const [key, value] of entries) {
    if (FORBIDDEN_KEYS.has(key)) throw new Error(`invalid_attribute:${key}`);
    if (Object.hasOwn(attributes, key)) attributes[key]!.push(value);
    else attributes[key] = [value];
  }
  return attributes;
}

export function parsePort(value?: string): number | undefined {
  if (value === undefined) return undefined;
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("invalid_port");
  return port;
}

export function parseTimeout(value?: string): number {
  if (value === undefined) return 30_000;
  const timeout = Number(value);
  if (!Number.isInteger(timeout) || timeout < 1_000 || timeout > 120_000)
    throw new Error("invalid_timeout");
  return timeout;
}

export function optionString(
  options: Record<string, string | boolean | string[]>,
  key: string,
  fallback?: string,
) {
  const value = options[key];
  if (typeof value === "string") return value;
  if (fallback !== undefined) return fallback;
  throw new Error(`required_option_missing:${key}`);
}

export async function reservePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolveListen());
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("ephemeral_port_unavailable");
  const port = address.port;
  await new Promise<void>((resolveClose, reject) =>
    server.close((error) => (error ? reject(error) : resolveClose())),
  );
  return port;
}

export async function readState(stateDir: string): Promise<RunnerState> {
  try {
    return JSON.parse(await readFile(resolve(stateDir, "runner.json"), "utf8")) as RunnerState;
  } catch {
    throw new Error("runner_metadata_missing: run `saml-chaos-lab metadata` first");
  }
}

const nonEmptyString = z.string().min(1);
const numericOption = z
  .union([nonEmptyString, z.number().int()])
  .transform((value) => String(value));

const cliConfigSchema = z
  .object({
    "login-url": nonEmptyString.optional(),
    "acs-url": nonEmptyString.optional(),
    "sp-entity-id": nonEmptyString.optional(),
    "success-url": nonEmptyString.optional(),
    "dom-selector": nonEmptyString.optional(),
    "failure-url": nonEmptyString.optional(),
    "sign-mode": nonEmptyString.optional(),
    "fail-on": nonEmptyString.optional(),
    "state-dir": nonEmptyString.optional(),
    "name-id": nonEmptyString.optional(),
    "name-id-format": nonEmptyString.optional(),
    port: numericOption.optional(),
    "ignore-https-errors": z.boolean().optional(),
    timeout: numericOption.optional(),
    attr: z.union([nonEmptyString, z.array(nonEmptyString)]).optional(),
    "license-key": nonEmptyString.optional(),
    "out-dir": nonEmptyString.optional(),
    format: nonEmptyString.optional(),
    "project-name": nonEmptyString.optional(),
    only: nonEmptyString.optional(),
    exclude: nonEmptyString.optional(),
    baseline: nonEmptyString.optional(),
    "fail-on-regression": z.boolean().optional(),
  })
  .strict();

export type CliConfig = z.infer<typeof cliConfigSchema>;

export async function loadCliConfig(configPath: string): Promise<CliConfig> {
  const raw = JSON.parse(await readFile(resolve(configPath), "utf8")) as unknown;
  const parsed = cliConfigSchema.safeParse(raw);
  if (!parsed.success) {
    throw new Error(`invalid_config:${parsed.error.issues[0]?.path.join(".") ?? "file"}`);
  }
  return parsed.data;
}

export async function writeMetadata(
  options: {
    out?: string;
    stateDir?: string;
    port?: number;
  } = {},
) {
  const stateDir = resolve(options.stateDir ?? ".saml-chaos-lab");
  await mkdir(stateDir, { recursive: true, mode: 0o700 });
  const projectId = "local";
  if (
    options.port !== undefined &&
    (!Number.isInteger(options.port) || options.port < 1 || options.port > 65535)
  )
    throw new Error("invalid_port");
  const port = options.port ?? (await reservePort());
  const entityId = `http://127.0.0.1:${port}/metadata/${projectId}`;
  const ssoUrl = `http://127.0.0.1:${port}/sso/${projectId}`;
  const masterKey = randomBytes(32);
  const certificates = await createProjectCertificates(projectId, masterKey);
  const current: SigningMaterial = {
    certificate: certificates.current.certificate,
    privateKey: decryptPrivateKey(certificates.current.encryptedPrivateKey, masterKey, projectId),
  };
  const next: SigningMaterial = {
    certificate: certificates.next.certificate,
    privateKey: decryptPrivateKey(certificates.next.encryptedPrivateKey, masterKey, projectId),
  };
  const state: RunnerState = {
    port,
    projectId,
    entityId,
    ssoUrl,
    current,
    next,
  };
  await writeFile(resolve(stateDir, "runner.json"), `${JSON.stringify(state, null, 2)}\n`, {
    mode: 0o600,
  });
  const metadata = generateMetadata({
    entityId,
    ssoUrl,
    certificates: [current.certificate, next.certificate],
  });
  const out = resolve(options.out ?? "./idp-metadata.xml");
  await mkdir(dirname(out), { recursive: true });
  await writeFile(out, metadata, "utf8");
  return { out, entityId, ssoUrl, metadata };
}

export function statusFor(
  expected: "accept" | "reject" | "observe" | "accept_or_reject",
  outcome: string,
): ScenarioCheckResult["status"] {
  if (outcome === "blocked") return "blocked";
  if (outcome === "error") return "error";
  if (outcome === "timeout" || outcome === "inconclusive") return "inconclusive";
  if (expected === "observe") return "passed";
  if (expected === "accept_or_reject") {
    return outcome === "success" || outcome === "rejected" ? "passed" : "failed";
  }
  return (expected === "accept" && outcome === "success") ||
    (expected === "reject" && outcome === "rejected")
    ? "passed"
    : "failed";
}

export function parseFailureUrls(pattern?: string): RegExp[] {
  if (!pattern) return [/\/saml\/error(?:\?|$)/];
  return [parseSafeRegex(pattern, "invalid_failure_url_pattern")];
}

export function parseSignMode(value?: string): SignMode {
  if (!value) return "assertion";
  if (value === "assertion" || value === "response" || value === "both") return value;
  throw new Error("invalid_sign_mode");
}

export function severityRank(severity: string): number {
  return severity === "critical" ? 3 : severity === "high" ? 2 : severity === "medium" ? 1 : 0;
}
