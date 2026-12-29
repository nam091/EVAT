export interface TokenSet {
  access_token: string;
  refresh_token?: string;
  id_token?: string;
  expires_at: number;
}

export interface AuthConfig {
  issuer: string;
  clientId: string;
  redirectUri: string;
}

const TOKENS_KEY = "vaa.auth.tokens";
const PKCE_KEY = "vaa.auth.pkce";

export function getAuthConfig(): AuthConfig {
  const issuer = import.meta.env.VITE_KEYCLOAK_ISSUER ?? "http://localhost:18081/realms/sac-tm";
  const clientId = import.meta.env.VITE_KEYCLOAK_CLIENT_ID ?? "sac-tm-frontend";
  const redirectUri = import.meta.env.VITE_OIDC_REDIRECT_URI ?? `${window.location.origin}/`;
  return { issuer, clientId, redirectUri };
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  bytes.forEach((b) => {
    binary += String.fromCharCode(b);
  });
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function randomString(length = 64): string {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return base64UrlEncode(new Uint8Array(digest));
}

export function saveTokens(tokens: TokenSet): void {
  try {
    sessionStorage.setItem(TOKENS_KEY, JSON.stringify(tokens));
  } catch {
    // sessionStorage unavailable
  }
}

export function loadTokens(): TokenSet | null {
  try {
    const raw = sessionStorage.getItem(TOKENS_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as TokenSet;
    if (!parsed.access_token) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function clearTokens(): void {
  try {
    sessionStorage.removeItem(TOKENS_KEY);
  } catch {
    // ignore
  }
}

export function decodeJwtPayload(token: string): Record<string, unknown> | null {
  try {
    const parts = token.split(".");
    if (parts.length < 2) return null;
    const normalized = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const json = decodeURIComponent(
      atob(padded)
        .split("")
        .map((c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0")}`)
        .join(""),
    );
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export async function beginLogin(): Promise<void> {
  const { issuer, clientId, redirectUri } = getAuthConfig();
  const verifier = randomString(64);
  const state = randomString(24);
  sessionStorage.setItem(PKCE_KEY, JSON.stringify({ verifier, state }));
  const challenge = await sha256Base64Url(verifier);
  const params = new URLSearchParams({
    client_id: clientId,
    response_type: "code",
    scope: "openid profile email",
    redirect_uri: redirectUri,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
  });
  window.location.assign(`${issuer}/protocol/openid-connect/auth?${params.toString()}`);
}

async function requestToken(body: URLSearchParams): Promise<TokenSet> {
  const { issuer } = getAuthConfig();
  const response = await fetch(`${issuer}/protocol/openid-connect/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!response.ok) {
    throw new Error(`OIDC token request failed (${response.status})`);
  }
  const data = (await response.json()) as {
    access_token: string;
    refresh_token?: string;
    id_token?: string;
    expires_in?: number;
  };
  const tokens: TokenSet = {
    access_token: data.access_token,
    refresh_token: data.refresh_token,
    id_token: data.id_token,
    expires_at: Date.now() + (data.expires_in ?? 300) * 1000,
  };
  saveTokens(tokens);
  return tokens;
}

export async function completeLogin(search: string): Promise<TokenSet | null> {
  const params = new URLSearchParams(search);
  const code = params.get("code");
  const state = params.get("state");
  if (!code) return null;
  const stored = sessionStorage.getItem(PKCE_KEY);
  sessionStorage.removeItem(PKCE_KEY);
  if (!stored) {
    throw new Error("Missing PKCE verifier for OIDC callback");
  }
  const { verifier, state: expectedState } = JSON.parse(stored) as { verifier: string; state: string };
  if (!state || state !== expectedState) {
    throw new Error("OIDC state mismatch");
  }
  const { clientId, redirectUri } = getAuthConfig();
  return requestToken(
    new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: verifier,
    }),
  );
}

export async function refreshTokens(tokens: TokenSet): Promise<TokenSet | null> {
  if (!tokens.refresh_token) return null;
  const { clientId } = getAuthConfig();
  try {
    return await requestToken(
      new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: tokens.refresh_token,
        client_id: clientId,
      }),
    );
  } catch {
    return null;
  }
}
