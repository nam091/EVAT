import { forwardRef, useEffect, useImperativeHandle, useMemo, useRef, useState } from "react";

import { buildDrawioEmbedUrl, getExpectedDrawioOrigin, parseDrawioMessage } from "../lib/drawio";

export interface DrawioImageExport {
  format: "png" | "svg";
  data: string;
}

export interface DrawioEmbedHandle {
  loadXml: (xml: string) => void;
  requestXml: () => void;
  fit: () => void;
  exportImage: (format: "png" | "svg") => Promise<DrawioImageExport>;
}

export interface DrawioEmbedProps {
  initialXml?: string | null;
  onXmlChange?: (xml: string) => void;
  onReady?: () => void;
  onRejectedMessage?: (origin: string) => void;
}

function seedDrawioIndexedDb(title: string, text: string): Promise<void> {
  if (typeof indexedDB === "undefined") return Promise.resolve();
  return new Promise((resolve) => {
    try {
      const request = indexedDB.open("database", 2);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains("objects")) db.createObjectStore("objects", { keyPath: "key" });
        if (!db.objectStoreNames.contains("files")) db.createObjectStore("files", { keyPath: "title" });
        if (!db.objectStoreNames.contains("filesInfo")) db.createObjectStore("filesInfo", { keyPath: "title" });
      };
      request.onerror = () => resolve();
      request.onblocked = () => resolve();
      request.onsuccess = () => {
        const db = request.result;
        try {
          const tx = db.transaction("files", "readwrite");
          tx.objectStore("files").put({ title, data: text });
          tx.oncomplete = () => {
            db.close();
            resolve();
          };
          tx.onerror = () => {
            db.close();
            resolve();
          };
        } catch {
          db.close();
          resolve();
        }
      };
    } catch {
      resolve();
    }
  });
}

/**
 * Air-gapped Draw.io embed. Every inbound postMessage is checked against the exact expected
 * origin before any XML payload is read; outbound messages are posted with targetOrigin set to
 * the same expected origin (never "*").
 */
export const DrawioEmbed = forwardRef<DrawioEmbedHandle, DrawioEmbedProps>(function DrawioEmbed(
  { initialXml, onXmlChange, onReady, onRejectedMessage },
  ref,
) {
  const iframeRef = useRef<HTMLIFrameElement>(null);
  const expectedOrigin = useMemo(() => getExpectedDrawioOrigin(), []);
  const [ready, setReady] = useState(false);
  const [embedSrc, setEmbedSrc] = useState<string | null>(null);
  const readyRef = useRef(false);
  const initialXmlRef = useRef(initialXml);
  initialXmlRef.current = initialXml;
  const callbacksRef = useRef({ onXmlChange, onReady, onRejectedMessage });
  callbacksRef.current = { onXmlChange, onReady, onRejectedMessage };
  const pendingImageRef = useRef<{
    format: "png" | "svg";
    resolve: (value: DrawioImageExport) => void;
    reject: (error: Error) => void;
    timer: number;
  } | null>(null);

  const post = (payload: Record<string, unknown>) => {
    iframeRef.current?.contentWindow?.postMessage(JSON.stringify(payload), expectedOrigin);
  };

  const closeFormatPanel = () => {
    try {
      const doc = iframeRef.current?.contentDocument;
      const panel = doc?.querySelector(".geFormatContainer");
      const rect = panel?.getBoundingClientRect();
      if (rect && rect.width > 10) {
        post({ action: "invokeAction", actionName: "format" });
      }
    } catch {
      // Same-origin Draw.io access is best-effort; format=0 remains the default.
    }
  };

  const postFit = () => {
    if (!readyRef.current) return;
    post({ action: "fit", border: 16, maxScale: 1 });
    window.setTimeout(() => {
      closeFormatPanel();
      window.setTimeout(() => {
        if (readyRef.current) post({ action: "fit", border: 16, maxScale: 1 });
      }, 120);
    }, 80);
  };

  useImperativeHandle(ref, () => ({
    loadXml: (xml: string) => {
      post({ action: "load", xml });
      window.setTimeout(postFit, 250);
    },
    requestXml: () => post({ action: "export", format: "xml" }),
    fit: postFit,
    exportImage: (format: "png" | "svg") =>
      new Promise<DrawioImageExport>((resolve, reject) => {
        if (!readyRef.current) {
          reject(new Error("Draw.io chưa sẵn sàng"));
          return;
        }
        if (pendingImageRef.current) {
          window.clearTimeout(pendingImageRef.current.timer);
          pendingImageRef.current.reject(new Error("Draw.io export bị thay thế"));
          pendingImageRef.current = null;
        }
        const timer = window.setTimeout(() => {
          pendingImageRef.current = null;
          reject(new Error("Draw.io export timeout"));
        }, 20000);
        pendingImageRef.current = { format, resolve, reject, timer };
        post({ action: "export", format, ...(format === "svg" ? { asText: true } : {}) });
      }),
  }));

  useEffect(() => {
    let cancelled = false;
    const seedLibraries = async () => {
      const libraries = [{ title: "SAC Architecture & DFD", url: "/drawio/sac-threat-modeling.xml" }];
      for (const library of libraries) {
        try {
          const response = await fetch(library.url, { cache: "no-store" });
          if (response.ok) {
            const text = await response.text();
            if (text.startsWith("<mxlibrary>")) {
              window.localStorage.setItem(library.title, text);
              await seedDrawioIndexedDb(library.title, text);
            }
          }
        } catch {
          // The editor still works with the default shapes if a local library cannot be seeded.
        }
      }
      if (!cancelled) setEmbedSrc(buildDrawioEmbedUrl());
    };
    void seedLibraries();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const handler = (event: MessageEvent) => {
      if (event.origin !== expectedOrigin) {
        callbacksRef.current.onRejectedMessage?.(event.origin);
        return;
      }
      const message = parseDrawioMessage(event, expectedOrigin);
      if (!message) return;
      if (message.event === "init") {
        readyRef.current = true;
        setReady(true);
        callbacksRef.current.onReady?.();
        iframeRef.current?.contentWindow?.postMessage(
          JSON.stringify({ action: "load", xml: initialXmlRef.current ?? "" }),
          expectedOrigin,
        );
      } else if (message.event === "load") {
        window.setTimeout(postFit, 80);
      } else if (message.event === "export" && pendingImageRef.current) {
        const pending = pendingImageRef.current;
        const format = typeof message.format === "string" ? message.format : "";
        if (format === pending.format && typeof message.data === "string") {
          window.clearTimeout(pending.timer);
          pendingImageRef.current = null;
          pending.resolve({ format: pending.format, data: message.data });
          return;
        }
      }
      if ((message.event === "save" || message.event === "export") && typeof message.xml === "string") {
        callbacksRef.current.onXmlChange?.(message.xml);
      }
    };
    window.addEventListener("message", handler);
    return () => window.removeEventListener("message", handler);
  }, [expectedOrigin]);

  useEffect(() => {
    const container = iframeRef.current?.parentElement;
    if (!container || typeof ResizeObserver === "undefined") return;
    let timer: number | undefined;
    let lastWidth = container.clientWidth;
    let lastHeight = container.clientHeight;
    const observer = new ResizeObserver((entries) => {
      const rect = entries[0]?.contentRect;
      if (!rect) return;
      if (Math.abs(rect.width - lastWidth) < 8 && Math.abs(rect.height - lastHeight) < 8) return;
      lastWidth = rect.width;
      lastHeight = rect.height;
      window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        if (readyRef.current) {
          postFit();
        }
      }, 180);
    });
    observer.observe(container);
    return () => {
      observer.disconnect();
      window.clearTimeout(timer);
    };
  }, [expectedOrigin]);

  return (
    <div className="drawio-frame h-full w-full" data-testid="drawio-frame" data-ready={ready ? "true" : "false"}>
      <iframe
        ref={iframeRef}
        title="Draw.io offline editor"
        src={embedSrc ?? undefined}
        className="h-full w-full border-0"
      />
    </div>
  );
});
