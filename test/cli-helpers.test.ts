import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  extractMultiOption,
  loadCliConfig,
  parseAttributes,
  parseOptions,
  parsePort,
  parseSafeRegex,
  parseTimeout,
  writeMetadata,
} from "../packages/cli/src/helpers.js";

describe("CLI option helpers", () => {
  it("treats --ignore-https-errors and --help as boolean flags", () => {
    expect(parseOptions(["--login-url", "https://sp.test/login", "--ignore-https-errors"])).toEqual(
      { "login-url": "https://sp.test/login", "ignore-https-errors": true },
    );
    expect(parseOptions(["--help"])).toEqual({ help: true });
    expect(() => parseOptions(["--ignore-https-errors", "--help"])).not.toThrow();
  });

  it("extracts repeated --attr flags with parseOptions-equivalent value validation", () => {
    const { rest, values } = extractMultiOption(
      ["--attr", "role=admin", "--login-url", "https://sp.test/login", "--attr", "team=sre"],
      "attr",
    );
    expect(rest).toEqual(["--login-url", "https://sp.test/login"]);
    expect(values).toEqual(["role=admin", "team=sre"]);
    expect(() => extractMultiOption(["--attr"], "attr")).toThrow("missing_option_value:attr");
    expect(() => extractMultiOption(["--attr", "--help"], "attr")).toThrow(
      "missing_option_value:attr",
    );
    expect(extractMultiOption(["--login-url", "https://sp.test"], "attr")).toEqual({
      rest: ["--login-url", "https://sp.test"],
      values: [],
    });
  });

  it("parses attribute maps, merges repeated keys, and defaults the synthetic role", () => {
    expect(parseAttributes()).toEqual({ role: ["saml-chaos-lab"] });
    expect(parseAttributes(["role=admin", "role=sre", "team=platform"])).toEqual({
      role: ["admin", "sre"],
      team: ["platform"],
    });
    expect(parseAttributes("role=admin")).toEqual({ role: ["admin"] });
    expect(parseAttributes({ role: ["admin", "sre"], team: "platform" })).toEqual({
      role: ["admin", "sre"],
      team: ["platform"],
    });
    expect(parseAttributes(["role="])).toEqual({ role: [""] });
    expect(() => parseAttributes(["missing-equals-sign"])).toThrow("invalid_attribute");
    expect(() => parseAttributes(["=novalue"])).toThrow("invalid_attribute");
  });

  it("compiles only safe regular expressions and rejects ReDoS or invalid patterns with the given error code", () => {
    expect(
      parseSafeRegex("^http:\/\/127\\.0\\.0\\.1:[0-9]+\/app$", "invalid_success_url_pattern"),
    ).toBeInstanceOf(RegExp);
    expect(() => parseSafeRegex("(a+)+$", "invalid_success_url_pattern")).toThrow(
      "invalid_success_url_pattern",
    );
    expect(() => parseSafeRegex("(a+)+$", "invalid_failure_url_pattern")).toThrow(
      "invalid_failure_url_pattern",
    );
    expect(() => parseSafeRegex("[unclosed", "invalid_failure_url_pattern")).toThrow(
      "invalid_failure_url_pattern",
    );
  });

  it("rejects prototype-pollution keys in options, attributes, and multi-options", () => {
    expect(() => parseOptions(["--__proto__", "x"])).toThrow("unexpected_argument:--__proto__");
    expect(() => parseOptions(["--constructor", "x"])).toThrow("unexpected_argument:--constructor");
    expect(() => parseOptions(["--prototype", "x"])).toThrow("unexpected_argument:--prototype");
    expect(() => parseAttributes(["__proto__=admin"])).toThrow("invalid_attribute:__proto__");
    expect(() => parseAttributes(["constructor=admin"])).toThrow("invalid_attribute:constructor");
    expect(() => parseAttributes(["prototype=admin"])).toThrow("invalid_attribute:prototype");
    expect(() => parseAttributes("__proto__=admin")).toThrow("invalid_attribute:__proto__");
    expect(() => parseAttributes({ constructor: "admin" })).toThrow(
      "invalid_attribute:constructor",
    );
    expect(() => parseAttributes({ prototype: "admin" })).toThrow("invalid_attribute:prototype");
    expect(() => extractMultiOption(["--__proto__", "x"], "__proto__")).toThrow(
      "unexpected_argument:--__proto__",
    );
    const polluted = parseAttributes(["role=admin"]);
    expect(Object.getPrototypeOf(polluted)).toBe(null);
    expect(({} as Record<string, unknown>)["role"]).toBeUndefined();
  });

  it("validates port and timeout ranges with stable error codes", () => {
    expect(parsePort(undefined)).toBeUndefined();
    expect(parsePort("4100")).toBe(4100);
    expect(parsePort("1")).toBe(1);
    expect(parsePort("65535")).toBe(65535);
    expect(() => parsePort("0")).toThrow("invalid_port");
    expect(() => parsePort("65536")).toThrow("invalid_port");
    expect(() => parsePort("not-a-port")).toThrow("invalid_port");
    expect(() => parsePort("4100.5")).toThrow("invalid_port");

    expect(parseTimeout(undefined)).toBe(30_000);
    expect(parseTimeout("1000")).toBe(1_000);
    expect(parseTimeout("120000")).toBe(120_000);
    expect(() => parseTimeout("999")).toThrow("invalid_timeout");
    expect(() => parseTimeout("120001")).toThrow("invalid_timeout");
    expect(() => parseTimeout("fast")).toThrow("invalid_timeout");
  });

  it("loads a JSON config and lets explicit CLI flags override config defaults", async () => {
    const dir = await mkdtemp(resolve(tmpdir(), "saml-chaos-cli-config-"));
    const file = resolve(dir, "config.json");
    await writeFile(
      file,
      JSON.stringify({
        "login-url": "https://config.test/login",
        "acs-url": "https://config.test/acs",
        "sp-entity-id": "urn:config:sp",
        "success-url": "^https://config\\.test/app$",
        "sign-mode": "response",
        "ignore-https-errors": true,
        timeout: "45000",
        attr: ["role=config", "team=platform"],
        "license-key": "commercial-passthrough",
      }),
      "utf8",
    );
    try {
      const config = await loadCliConfig(file);
      expect(config["login-url"]).toBe("https://config.test/login");
      expect(config["ignore-https-errors"]).toBe(true);
      expect(config.attr).toEqual(["role=config", "team=platform"]);
      expect(config["license-key"]).toBe("commercial-passthrough");

      const merged = {
        ...config,
        "login-url": "https://cli.test/login",
        attrs: ["role=cli"],
      };
      expect(merged["login-url"]).toBe("https://cli.test/login");
      expect(parseAttributes(merged.attrs)).toEqual({ role: ["cli"] });
      expect(parseTimeout(merged.timeout)).toBe(45_000);
      await expect(loadCliConfig(resolve(dir, "missing.json"))).rejects.toThrow();
      const bad = resolve(dir, "bad.json");
      await writeFile(bad, JSON.stringify({ timeout: 30.5 }), "utf8");
      await expect(loadCliConfig(bad)).rejects.toThrow("invalid_config:timeout");

      const unknown = resolve(dir, "unknown-key.json");
      await writeFile(unknown, JSON.stringify({ "login-url": "https://x.test", typo: 1 }), "utf8");
      await expect(loadCliConfig(unknown)).rejects.toThrow("invalid_config:");

      const integers = resolve(dir, "integer-options.json");
      await writeFile(integers, JSON.stringify({ port: 4100, timeout: 30000 }), "utf8");
      const normalized = await loadCliConfig(integers);
      expect(normalized.port).toBe("4100");
      expect(normalized.timeout).toBe("30000");

      const strings = resolve(dir, "string-options.json");
      await writeFile(strings, JSON.stringify({ port: "4100", timeout: "30000" }), "utf8");
      const asStrings = await loadCliConfig(strings);
      expect(asStrings.port).toBe("4100");
      expect(asStrings.timeout).toBe("30000");

      const empty = resolve(dir, "empty-string.json");
      await writeFile(empty, JSON.stringify({ "login-url": "" }), "utf8");
      await expect(loadCliConfig(empty)).rejects.toThrow("invalid_config:login-url");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("writes metadata state on an explicit fixed port", async () => {
    const dir = await mkdtemp(resolve(tmpdir(), "saml-chaos-cli-port-"));
    try {
      const result = await writeMetadata({
        stateDir: resolve(dir, "state"),
        out: resolve(dir, "idp-metadata.xml"),
        port: 45_999,
      });
      expect(result.entityId).toBe("http://127.0.0.1:45999/metadata/local");
      expect(result.ssoUrl).toBe("http://127.0.0.1:45999/sso/local");
      await expect(writeMetadata({ stateDir: resolve(dir, "state"), port: 0 })).rejects.toThrow(
        "invalid_port",
      );
      await expect(
        writeMetadata({ stateDir: resolve(dir, "state"), port: 4100.5 }),
      ).rejects.toThrow("invalid_port");
      await expect(writeMetadata({ stateDir: resolve(dir, "state"), port: 65536 })).rejects.toThrow(
        "invalid_port",
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
