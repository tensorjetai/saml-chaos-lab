import { describe, expect, it } from "vitest";
import { XMLValidator } from "fast-xml-parser";
import {
  generateResponse,
  generateSigningMaterial,
  signXml,
  verifyXmlSignature,
} from "@saml-chaos/saml-core";
import { parseFailureUrls, parseSignMode } from "../packages/cli/src/helpers.js";

describe("XML signature known-answer behavior", () => {
  it("validates a signed assertion and rejects a post-sign mutation", () => {
    const material = generateSigningMaterial();
    const unsigned =
      '<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a"><saml:Issuer>https://idp.test</saml:Issuer></saml:Assertion>';
    const signed = signXml(unsigned, material, "//*[local-name(.)='Assertion']");
    expect(verifyXmlSignature(signed, material.certificate)).toBe(true);
    expect(
      verifyXmlSignature(
        signed.replace("https://idp.test", "https://evil.test"),
        material.certificate,
      ),
    ).toBe(false);
  });

  it("rejects unsigned responses, foreign certificates, stripped signatures, and flipped SignatureValue bytes", () => {
    const signing = generateSigningMaterial();
    const foreign = generateSigningMaterial();
    const basePlan = {
      issuer: "https://idp.test/metadata",
      requestId: "_req",
      destination: "https://sp.test/acs",
      audience: "urn:sp",
      nameId: "user@test.example",
      nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
      attributes: {},
      signing,
    };
    const signed = generateResponse(basePlan);
    expect(verifyXmlSignature(signed.xml, signing.certificate)).toBe(true);

    const unsigned = generateResponse({ ...basePlan, unsigned: true });
    expect(verifyXmlSignature(unsigned.xml, signing.certificate)).toBe(false);

    expect(verifyXmlSignature(signed.xml, foreign.certificate)).toBe(false);

    const stripped = signed.xml.replace(/<[\w:]*Signature\b[\s\S]*?<\/[\w:]*Signature>/, "");
    expect(stripped).not.toBe(signed.xml);
    expect(verifyXmlSignature(stripped, signing.certificate)).toBe(false);

    const flipped = signed.xml.replace(
      /(<[\w:]*SignatureValue>)([^<]{8})/,
      (_match, open: string, value: string) =>
        open + (value[0] === "A" ? "B" : "A") + value.slice(1),
    );
    expect(flipped).not.toBe(signed.xml);
    expect(verifyXmlSignature(flipped, signing.certificate)).toBe(false);

    const nameIdTampered = signed.xml.replace(">user@test.example<", ">evil@test.example<");
    expect(nameIdTampered).not.toBe(signed.xml);
    expect(verifyXmlSignature(nameIdTampered, signing.certificate)).toBe(false);
  });

  it("pins explicit validity windows into every time-bearing element and stays verifiable", () => {
    const signing = generateSigningMaterial();
    const basePlan = {
      issuer: "https://idp.test/metadata",
      requestId: "_req",
      destination: "https://sp.test/acs",
      audience: "urn:sp",
      nameId: "user@test.example",
      nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
      attributes: {},
      signing,
    };
    const windowed = generateResponse({
      ...basePlan,
      conditionsNotBefore: new Date("2026-07-16T00:00:00Z"),
      conditionsNotOnOrAfter: new Date("2026-07-16T00:05:00Z"),
    });
    expect(windowed.notBefore).toBe("2026-07-16T00:00:00.000Z");
    expect(windowed.notOnOrAfter).toBe("2026-07-16T00:05:00.000Z");
    expect(windowed.xml).toContain('NotBefore="2026-07-16T00:00:00.000Z"');
    // Conditions, SubjectConfirmationData, and SessionNotOnOrAfter must all
    // carry the pinned expiry so no consumer sees a different validity window.
    expect(windowed.xml.match(/NotOnOrAfter="2026-07-16T00:05:00\.000Z"/g)).toHaveLength(3);
    expect(verifyXmlSignature(windowed.xml, signing.certificate)).toBe(true);
  });

  it("supports response-level and dual assertion+response signing modes", () => {
    const signing = generateSigningMaterial();
    const basePlan = {
      issuer: "https://idp.test/metadata",
      requestId: "_req",
      destination: "https://sp.test/acs",
      audience: "urn:sp",
      nameId: "user@test.example",
      nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
      attributes: {},
      signing,
    };
    const responseSigned = generateResponse({ ...basePlan, signMode: "response" });
    expect(responseSigned.xml.match(/<(?:ds:)?Signature\b/g)).toHaveLength(1);
    expect(verifyXmlSignature(responseSigned.xml, signing.certificate)).toBe(true);

    const bothSigned = generateResponse({ ...basePlan, signMode: "both" });
    expect(bothSigned.xml.match(/<(?:ds:)?Signature\b/g)).toHaveLength(2);
    expect(verifyXmlSignature(bothSigned.xml, signing.certificate)).toBe(true);

    expect(parseSignMode(undefined)).toBe("assertion");
    expect(parseSignMode("both")).toBe("both");
    expect(() => parseSignMode("invalid")).toThrow("invalid_sign_mode");
    expect(parseFailureUrls("/auth/failed$")[0]!.test("/auth/failed")).toBe(true);
    expect(() => parseFailureUrls("[unclosed")).toThrow("invalid_failure_url_pattern");
  });

  it("renders a custom StatusCode and omits Conditions while keeping the signed XML verifiable", () => {
    const signing = generateSigningMaterial();
    const basePlan = {
      issuer: "https://idp.test/metadata",
      requestId: "_req",
      destination: "https://sp.test/acs",
      audience: "urn:sp",
      nameId: "user@test.example",
      nameIdFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
      attributes: {},
      signing,
    };
    const failure = generateResponse({
      ...basePlan,
      statusCode: "urn:oasis:names:tc:SAML:2.0:status:Responder",
    });
    expect(failure.xml).toContain(
      '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Responder"/>',
    );
    expect(XMLValidator.validate(failure.xml)).toBe(true);
    expect(verifyXmlSignature(failure.xml, signing.certificate)).toBe(true);

    const omitted = generateResponse({ ...basePlan, omitConditions: true });
    expect(omitted.xml).not.toContain("<saml:Conditions");
    expect(omitted.xml).not.toContain("<saml:AudienceRestriction");
    expect(XMLValidator.validate(omitted.xml)).toBe(true);
    expect(verifyXmlSignature(omitted.xml, signing.certificate)).toBe(true);

    const included = generateResponse({ ...basePlan, omitConditions: false });
    expect(included.xml).toContain("<saml:Conditions");
    expect(verifyXmlSignature(included.xml, signing.certificate)).toBe(true);
  });
});
