export const DRAWIO_EMBED_PARAMS = "embed=1&proto=json&spin=1&noSaveBtn=1&libraries=1&offline=1&format=0";

export interface DrawioMessage {
  event: string;
  xml?: string;
  [key: string]: unknown;
}

/**
 * Expected Draw.io origin. The air-gapped Draw.io instance is reverse-proxied
 * same-origin at /drawio/, so the default is window.location.origin.
 */
export function getExpectedDrawioOrigin(): string {
  const configured = import.meta.env.VITE_DRAWIO_ORIGIN;
  if (configured && configured !== "self") {
    return new URL(configured).origin;
  }
  return window.location.origin;
}

export function buildDrawioEmbedUrl(): string {
  const base = import.meta.env.VITE_DRAWIO_URL ?? "/drawio/";
  const url = new URL(base, window.location.origin);
  return `${url.origin}${url.pathname}?${DRAWIO_EMBED_PARAMS}`;
}

export function isTrustedDrawioOrigin(origin: string, expectedOrigin: string = getExpectedDrawioOrigin()): boolean {
  return origin === expectedOrigin;
}

/**
 * Strict postMessage guard: rejects any message whose event.origin is not the
 * expected Draw.io origin before touching the XML payload.
 */
export function parseDrawioMessage(event: MessageEvent, expectedOrigin: string = getExpectedDrawioOrigin()): DrawioMessage | null {
  if (!isTrustedDrawioOrigin(event.origin, expectedOrigin)) {
    return null;
  }
  let data: unknown = event.data;
  if (typeof data === "string") {
    try {
      data = JSON.parse(data);
    } catch {
      return null;
    }
  }
  if (!data || typeof data !== "object") {
    return null;
  }
  const message = data as Record<string, unknown>;
  if (typeof message.event !== "string") {
    return null;
  }
  return message as DrawioMessage;
}
