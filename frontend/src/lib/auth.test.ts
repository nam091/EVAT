import { afterEach, describe, expect, it, vi } from "vitest";

import {
  base64UrlEncode,
  clearTokens,
  completeLogin,
  decodeJwtPayload,
  loadTokens,
  saveTokens,
  sha256Base64Url,
} from "./auth";

afterEach(() => {
  vi.restoreAllMocks();
  window.sessionStorage.clear();
});

describe("auth PKCE helpers", () => {
  it("encodes bytes as unpadded base64url", () => {
    expect(base64UrlEncode(new Uint8Array([251, 255, 254]))).toBe("-__-");
    expect(base64UrlEncode(new TextEncoder().encode("hello"))).toBe("aGVsbG8");
  });

  it("computes the RFC 7636 S256 challenge for the known vector", async () => {
    // RFC 7636 Appendix B: verifier -> challenge
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const challenge = await sha256Base64Url(verifier);
    expect(challenge).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
  });

  it("computes SHA-256('abc') base64url correctly", async () => {
    expect(await sha256Base64Url("abc")).toBe("ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
  });

  it("stores, loads and clears tokens in sessionStorage", () => {
    saveTokens({ access_token: "a.b.c", expires_at: 123 });
    expect(loadTokens()).toEqual({ access_token: "a.b.c", expires_at: 123 });
    clearTokens();
    expect(loadTokens()).toBeNull();
  });

  it("decodes JWT payload claims", () => {
    const payload = { sub: "sac-lead", role: "SAC_LEAD", tenant_id: "tenant-demo" };
    const encoded = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
    expect(decodeJwtPayload(`header.${encoded}.sig`)).toEqual(payload);
    expect(decodeJwtPayload("not-a-jwt")).toBeNull();
  });

  it("rejects an OIDC callback whose state does not match the stored PKCE state", async () => {
    window.sessionStorage.setItem("vaa.auth.pkce", JSON.stringify({ verifier: "v", state: "expected" }));
    await expect(completeLogin("?code=abc&state=wrong")).rejects.toThrow("OIDC state mismatch");
  });

  it("exchanges the code with the stored code_verifier", async () => {
    window.sessionStorage.setItem("vaa.auth.pkce", JSON.stringify({ verifier: "verifier-123", state: "st-1" }));
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ access_token: "tok", refresh_token: "ref", expires_in: 300 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const tokens = await completeLogin("?code=code-1&state=st-1");
    expect(tokens?.access_token).toBe("tok");
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0];
    expect(String(url)).toContain("/protocol/openid-connect/token");
    const body = new URLSearchParams(String((init as RequestInit).body));
    expect(body.get("grant_type")).toBe("authorization_code");
    expect(body.get("code")).toBe("code-1");
    expect(body.get("code_verifier")).toBe("verifier-123");
    expect(loadTokens()?.access_token).toBe("tok");
  });
});
