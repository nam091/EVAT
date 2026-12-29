import { describe, expect, it } from "vitest";

import {
  DRAWIO_EMBED_PARAMS,
  buildDrawioEmbedUrl,
  getExpectedDrawioOrigin,
  isTrustedDrawioOrigin,
  parseDrawioMessage,
} from "./drawio";

describe("drawio embed protocol", () => {
  it("uses the mandated air-gapped embed parameters", () => {
    for (const param of ["embed=1", "proto=json", "spin=1", "noSaveBtn=1", "libraries=1", "offline=1", "format=0"]) {
      expect(DRAWIO_EMBED_PARAMS).toContain(param);
    }
  });

  it("builds a same-origin embed URL with the mandated params", () => {
    const url = new URL(buildDrawioEmbedUrl());
    expect(url.origin).toBe(window.location.origin);
    expect(url.pathname).toBe("/drawio/");
    expect(url.searchParams.get("embed")).toBe("1");
    expect(url.searchParams.get("proto")).toBe("json");
    expect(url.searchParams.get("offline")).toBe("1");
    expect(url.searchParams.get("format")).toBe("0");
  });

  it("defaults expected origin to window.location.origin", () => {
    expect(getExpectedDrawioOrigin()).toBe(window.location.origin);
  });

  it("strictly rejects any origin that is not the exact expected origin", () => {
    const expected = "http://localhost:18080";
    expect(isTrustedDrawioOrigin("http://localhost:18080", expected)).toBe(true);
    expect(isTrustedDrawioOrigin("http://localhost:18081", expected)).toBe(false);
    expect(isTrustedDrawioOrigin("https://localhost:18080", expected)).toBe(false);
    expect(isTrustedDrawioOrigin("http://localhost:18080.evil.example", expected)).toBe(false);
    expect(isTrustedDrawioOrigin("null", expected)).toBe(false);
    expect(isTrustedDrawioOrigin("", expected)).toBe(false);
  });

  it("parseDrawioMessage drops messages from untrusted origins before reading XML", () => {
    const expected = "http://localhost:18080";
    const forged = new MessageEvent("message", {
      origin: "https://evil.example",
      data: JSON.stringify({ event: "save", xml: "<mxfile>forged</mxfile>" }),
    });
    expect(parseDrawioMessage(forged, expected)).toBeNull();

    const trusted = new MessageEvent("message", {
      origin: expected,
      data: JSON.stringify({ event: "save", xml: "<mxfile>ok</mxfile>" }),
    });
    expect(parseDrawioMessage(trusted, expected)).toEqual({ event: "save", xml: "<mxfile>ok</mxfile>" });
  });

  it("parseDrawioMessage ignores malformed payloads", () => {
    const expected = "http://localhost:18080";
    expect(parseDrawioMessage(new MessageEvent("message", { origin: expected, data: "not-json" }), expected)).toBeNull();
    expect(parseDrawioMessage(new MessageEvent("message", { origin: expected, data: { xml: "x" } }), expected)).toBeNull();
    expect(parseDrawioMessage(new MessageEvent("message", { origin: expected, data: null }), expected)).toBeNull();
  });
});
