import { describe, expect, it } from "vitest";
import {
  generateSigningMaterial,
  verifyXmlSignature,
  type ResponsePlan,
} from "@saml-chaos/saml-core";
import { buildScenarioPlan, renderScenario, scenarioCatalog } from "@saml-chaos/scenarios";
import { statusFor } from "../packages/cli/src/helpers.js";

const current = generateSigningMaterial();
const next = generateSigningMaterial();
const base: ResponsePlan = {
  issuer: "https://idp.example/metadata/p1",
  requestId: "_request",
  destination: "https://sp.example/saml/acs",
  audience: "urn:sp",
  nameId: "synthetic@invalid.example",
  nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
  attributes: { role: ["tester"] },
  signing: current,
  now: new Date("2026-07-16T00:00:00Z"),
};

describe("open-core baseline scenario catalog", () => {
  it("contains six deterministic baseline scenarios", () => {
    expect(scenarioCatalog).toHaveLength(6);
    expect(new Set(scenarioCatalog.map((item) => item.id)).size).toBe(6);
    expect(scenarioCatalog.every((item) => item.catalogVersion === "2.0.0")).toBe(true);
    expect(scenarioCatalog.every((item) => item.tier === "free")).toBe(true);
  });

  it.each([
    ["SAML-TIME-001", "expired"],
    ["SAML-AUD-001", "wrong_audience"],
    ["SAML-DEST-001", "wrong_destination"],
    ["SAML-ISS-001", "wrong_issuer"],
  ])("applies only declared pre-sign mutation for %s", (id, mutation) => {
    const built = buildScenarioPlan(id, base, { current, next });
    expect(built.mutations).toEqual([mutation]);
  });

  it.each([
    ["SAML-TIME-001", 'NotOnOrAfter="2026-07-15T23:55:00.000Z"', "2026-07-16T00:05:00.000Z"],
    [
      "SAML-AUD-001",
      "<saml:Audience>urn:saml-chaos:wrong-audience</saml:Audience>",
      "<saml:Audience>urn:sp</saml:Audience>",
    ],
    [
      "SAML-DEST-001",
      'Destination="https://invalid.example/wrong-destination"',
      'Destination="https://sp.example/saml/acs"',
    ],
    [
      "SAML-ISS-001",
      "<saml:Issuer>https://invalid.example/wrong-issuer</saml:Issuer>",
      "https://idp.example/metadata/p1",
    ],
  ])(
    "renders %s so the mutated value reaches the signed XML and the original value is gone",
    (id, expected, forbidden) => {
      const rendered = renderScenario(id, base, { current, next });
      expect(rendered.xml).toContain(expected);
      expect(rendered.xml).not.toContain(forbidden);
      // Pre-sign mutations must stay cryptographically valid so SPs reject on
      // policy (time/audience/destination/issuer), not on a broken signature.
      expect(verifyXmlSignature(rendered.xml, current.certificate)).toBe(true);
    },
  );

  it("produces valid baseline and invalid post-sign tamper mutation", () => {
    const baseline = renderScenario("SAML-BASE-001", base, { current, next });
    const tampered = renderScenario("SAML-SIG-001", base, { current, next });
    expect(verifyXmlSignature(baseline.xml, current.certificate)).toBe(true);
    expect(verifyXmlSignature(tampered.xml, current.certificate)).toBe(false);
  });

  it("tamper the signed NameID content for special-character, substring-colliding, and already-tampered values", () => {
    const tamperCases = [
      "user+a&b@sp.example",
      "local",
      "tampered-user@invalid.example",
      '<weird>&"quote"@sp.example',
    ];
    for (const nameId of tamperCases) {
      const tampered = renderScenario("SAML-SIG-001", { ...base, nameId }, { current, next });
      expect(verifyXmlSignature(tampered.xml, current.certificate)).toBe(false);
      const expected =
        nameId === "tampered-user@invalid.example"
          ? "tampered-alt@invalid.example"
          : "tampered-user@invalid.example";
      expect(tampered.xml).toContain(`>${expected}</saml:NameID>`);
      expect(tampered.xml).not.toContain(`>${nameId}</saml:NameID>`);
    }
  });

  it("expires TIME-001 beyond the documented two-minute clock-skew boundary", () => {
    const built = buildScenarioPlan("SAML-TIME-001", base, { current, next });
    expect(built.plan.conditionsNotOnOrAfter?.getTime()).toBeLessThanOrEqual(
      base.now!.getTime() - 5 * 60_000,
    );
  });

  it("evaluates accept_or_reject outcomes as passed for local success or rejection and preserves fail-closed states", () => {
    expect(statusFor("accept_or_reject", "success")).toBe("passed");
    expect(statusFor("accept_or_reject", "rejected")).toBe("passed");
    expect(statusFor("accept_or_reject", "inconclusive")).toBe("inconclusive");
    expect(statusFor("accept_or_reject", "blocked")).toBe("blocked");
    expect(statusFor("accept_or_reject", "error")).toBe("error");
    expect(statusFor("accept_or_reject", "timeout")).toBe("inconclusive");
  });
});
