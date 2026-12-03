import { execFile } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createServer } from "node:net";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { promisify } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { XMLParser } from "fast-xml-parser";
import { createProjectCertificates, decryptPrivateKey } from "@saml-chaos/saml-core";
import { buildFixtureSp } from "../../fixtures/vulnerable-sp/src/app.js";
import { runLocalTest, parseFailureUrls } from "../../packages/cli/src/index.js";

async function reservePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolveListen, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolveListen);
  });
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("ephemeral_port_unavailable");
  const port = address.port;
  await new Promise<void>((resolveClose, reject) =>
    server.close((error) => (error ? reject(error) : resolveClose())),
  );
  return port;
}

function parseAssertion(xml: string): {
  nameId: string;
  nameIdFormat: string;
  attributes: Record<string, string[]>;
} {
  const parsed = new XMLParser({
    ignoreAttributes: false,
    removeNSPrefix: true,
    parseTagValue: false,
    trimValues: true,
  }).parse(xml) as {
    Response?: {
      Assertion?: {
        Subject?: { NameID?: { "#text": string; "@_Format": string } };
        AttributeStatement?: {
          Attribute?:
            | { "@_Name": string; AttributeValue?: { "#text": string } | { "#text": string }[] }
            | { "@_Name": string; AttributeValue?: { "#text": string } | { "#text": string }[] }[];
        };
      };
    };
  };
  const assertion = parsed.Response?.Assertion;
  if (!assertion?.Subject?.NameID) throw new Error("nameid_missing_from_captured_response");
  const rawAttributes = assertion.AttributeStatement?.Attribute;
  const list =
    rawAttributes === undefined
      ? []
      : Array.isArray(rawAttributes)
        ? rawAttributes
        : [rawAttributes];
  const attributes: Record<string, string[]> = {};
  for (const attribute of list) {
    const values = attribute.AttributeValue ?? [];
    attributes[attribute["@_Name"]] = (Array.isArray(values) ? values : [values]).map(
      (entry) => entry["#text"],
    );
  }
  return {
    nameId: assertion.Subject.NameID["#text"],
    nameIdFormat: assertion.Subject.NameID["@_Format"],
    attributes,
  };
}

describe("local OSS CLI runner", () => {
  const stateDir = resolve(tmpdir(), `saml-chaos-oss-cli-${Date.now()}`);
  let workspaceDir = "";
  let fixture: ReturnType<typeof buildFixtureSp> | undefined;
  let fixturePort = 0;
  let metadataFile = "";
  let capturedResponses: string[] = [];

  beforeAll(async () => {
    workspaceDir = await mkdtemp(resolve(tmpdir(), "saml-chaos-oss-cli-"));
    metadataFile = resolve(workspaceDir, "idp-metadata.xml");
    const fixedPort = await reservePort();
    const { stdout } = await promisify(execFile)(process.execPath, [
      resolve("packages/cli/bin/saml-chaos-lab.mjs"),
      "metadata",
      "--state-dir",
      stateDir,
      "--out",
      metadataFile,
      "--port",
      String(fixedPort),
    ]);
    expect(stdout).toContain(`http://127.0.0.1:${fixedPort}/metadata/local`);
    const state = JSON.parse(await readFile(resolve(stateDir, "runner.json"), "utf8")) as {
      port: number;
      entityId: string;
      ssoUrl: string;
      current: { certificate: string };
      next: { certificate: string };
    };
    expect(state.port).toBe(fixedPort);
    fixturePort = await reservePort();
    const acsUrl = `http://127.0.0.1:${fixturePort}/saml/acs`;
    fixture = buildFixtureSp({
      spEntityId: "urn:cli:fixture:sp",
      idpEntityId: state.entityId,
      idpSsoUrl: state.ssoUrl,
      acsUrl,
      trustedCertificates: async () => [state.current.certificate, state.next.certificate],
      onSamlResponse: (xml) => {
        capturedResponses.push(xml);
      },
    });
    fixture.get("/external-redirect", (_request, reply) => reply.redirect("http://127.0.0.1:1/"));
    await fixture.listen({ host: "127.0.0.1", port: fixturePort });
    expect(await readFile(metadataFile, "utf8")).toContain("EntityDescriptor");
  });

  afterAll(async () => {
    await fixture?.close();
    await Promise.all([
      rm(stateDir, { recursive: true, force: true }),
      rm(workspaceDir, { recursive: true, force: true }),
    ]);
  });

  it("runs all six baseline checks and fails closed on inconclusive or external-redirect baselines", async () => {
    const common = {
      "login-url": `http://127.0.0.1:${fixturePort}/login`,
      "acs-url": `http://127.0.0.1:${fixturePort}/saml/acs`,
      "sp-entity-id": "urn:cli:fixture:sp",
      "success-url": "^http://127\\.0\\.0\\.1:[0-9]+/success$",
      "state-dir": stateDir,
      "fail-on": "critical",
    };
    const free = await runLocalTest(common);
    expect(free).toEqual({ exitCode: 0, executed: 6 });

    const incomplete = await runLocalTest({
      ...common,
      "success-url": "^https://never-matches.invalid/$",
    });
    expect(incomplete).toEqual({ exitCode: 2, executed: 1 });

    const redirected = await runLocalTest({
      ...common,
      "login-url": `http://127.0.0.1:${fixturePort}/external-redirect`,
    });
    expect(redirected).toEqual({ exitCode: 2, executed: 1 });
  }, 180_000);

  it("delivers config-only defaults and CLI overrides to the SP as actual assertion content", async () => {
    const configFile = resolve(workspaceDir, "cli-config.json");
    await writeFile(
      configFile,
      JSON.stringify({
        "login-url": `http://127.0.0.1:${fixturePort}/login`,
        "acs-url": `http://127.0.0.1:${fixturePort}/saml/acs`,
        "sp-entity-id": "urn:cli:fixture:sp",
        "success-url": "^http://127\\.0\\.0\\.1:[0-9]+/success$",
        "state-dir": stateDir,
        "fail-on": "critical",
        "name-id": "config-user@invalid.example",
        "name-id-format": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        attr: ["role=config", "team=platform"],
        timeout: 20000,
      }),
      "utf8",
    );

    capturedResponses = [];
    const viaProgrammaticConfig = await runLocalTest({ config: configFile });
    expect(viaProgrammaticConfig).toEqual({ exitCode: 0, executed: 6 });
    const configAssertions = capturedResponses.map(parseAssertion);
    expect(configAssertions.length).toBeGreaterThanOrEqual(6);
    const configNameIds = configAssertions.map((assertion) => assertion.nameId).sort();
    expect(configNameIds.filter((id) => id === "config-user@invalid.example")).toHaveLength(5);
    expect(configNameIds.filter((id) => id === "tampered-user@invalid.example")).toHaveLength(1);
    for (const assertion of configAssertions) {
      expect(assertion.nameIdFormat).toBe("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress");
      expect(assertion.attributes).toEqual({ role: ["config"], team: ["platform"] });
    }

    capturedResponses = [];
    const { stdout } = await promisify(execFile)(
      process.execPath,
      [
        resolve("packages/cli/bin/saml-chaos-lab.mjs"),
        "test",
        "--config",
        configFile,
        "--name-id",
        "cli-user@invalid.example",
        "--name-id-format",
        "urn:oasis:names:tc:SAML:1.1:nameid-format:persistent",
        "--attr",
        "role=cli",
        "--attr",
        "team=sre",
        "--timeout",
        "25000",
      ],
      { env: { ...process.env, GITHUB_STEP_SUMMARY: "" } },
    );
    expect(stdout).toContain("SAML-BASE-001 | passed");
    expect(stdout).toContain("https://saml.tensorjetai.com");
    const cliAssertions = capturedResponses.map(parseAssertion);
    expect(cliAssertions.length).toBeGreaterThanOrEqual(6);
    const cliNameIds = cliAssertions.map((assertion) => assertion.nameId).sort();
    expect(cliNameIds.filter((id) => id === "cli-user@invalid.example")).toHaveLength(5);
    expect(cliNameIds.filter((id) => id === "tampered-user@invalid.example")).toHaveLength(1);
    for (const assertion of cliAssertions) {
      expect(assertion.nameIdFormat).toBe("urn:oasis:names:tc:SAML:1.1:nameid-format:persistent");
      expect(assertion.attributes).toEqual({ role: ["cli"], team: ["sre"] });
    }
  }, 240_000);

  it("rejects ReDoS-prone --success-url and --failure-url patterns with stable error codes", async () => {
    const common = {
      "login-url": `http://127.0.0.1:${fixturePort}/login`,
      "acs-url": `http://127.0.0.1:${fixturePort}/saml/acs`,
      "sp-entity-id": "urn:cli:fixture:sp",
      "success-url": "^http://127\\.0\\.0\\.1:[0-9]+/success$",
      "state-dir": stateDir,
    };
    await expect(runLocalTest({ ...common, "success-url": "(a+)+$" })).rejects.toThrow(
      "invalid_success_url_pattern",
    );
    await expect(runLocalTest({ ...common, "failure-url": "(a+)+$" })).rejects.toThrow(
      "invalid_failure_url_pattern",
    );
    expect(() => parseFailureUrls("[unclosed")).toThrow("invalid_failure_url_pattern");
    expect(parseFailureUrls("^http:\/\/127\\.0\\.0\\.1:[0-9]+\/app$").length).toBe(1);
  });

  it("fails closed on self-signed HTTPS unless --ignore-https-errors is passed via CLI", async () => {
    const tlsKey = randomBytes(32);
    const certs = await createProjectCertificates("https-sp", tlsKey);
    const key = decryptPrivateKey(certs.current.encryptedPrivateKey, tlsKey, "https-sp");
    const cert = certs.current.certificate;
    const httpsPort = await reservePort();
    const state = JSON.parse(await readFile(resolve(stateDir, "runner.json"), "utf8")) as {
      entityId: string;
      ssoUrl: string;
      current: { certificate: string };
      next: { certificate: string };
    };
    const httpsFixture = buildFixtureSp({
      spEntityId: "urn:cli:fixture:https-sp",
      idpEntityId: state.entityId,
      idpSsoUrl: state.ssoUrl,
      acsUrl: `https://127.0.0.1:${httpsPort}/saml/acs`,
      trustedCertificates: async () => [state.current.certificate, state.next.certificate],
      https: { key, cert },
    });
    await httpsFixture.listen({ host: "127.0.0.1", port: httpsPort });
    try {
      const baseArgs = [
        resolve("packages/cli/bin/saml-chaos-lab.mjs"),
        "test",
        "--login-url",
        `https://127.0.0.1:${httpsPort}/login`,
        "--acs-url",
        `https://127.0.0.1:${httpsPort}/saml/acs`,
        "--sp-entity-id",
        "urn:cli:fixture:https-sp",
        "--success-url",
        "^https://127\\.0\\.0\\.1:[0-9]+/success$",
        "--state-dir",
        stateDir,
        "--fail-on",
        "critical",
      ];
      await expect(
        promisify(execFile)(process.execPath, baseArgs, {
          env: { ...process.env, GITHUB_STEP_SUMMARY: "" },
        }),
      ).rejects.toMatchObject({ code: 2 });

      const { stdout } = await promisify(execFile)(
        process.execPath,
        [...baseArgs, "--ignore-https-errors"],
        { env: { ...process.env, GITHUB_STEP_SUMMARY: "" } },
      );
      expect(stdout).toContain("SAML-BASE-001 | passed");
    } finally {
      await httpsFixture.close();
    }
  }, 240_000);
});
