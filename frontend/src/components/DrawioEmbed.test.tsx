import { createRef } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";

import { DrawioEmbed, type DrawioEmbedHandle } from "./DrawioEmbed";

function dispatchMessage(origin: string, data: unknown) {
  act(() => {
    window.dispatchEvent(new MessageEvent("message", { origin, data: JSON.stringify(data) }));
  });
}

describe("DrawioEmbed", () => {
  beforeEach(() => {
    vi.stubGlobal("fetch", vi.fn(() => new Promise(() => undefined)));
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("rejects messages from a foreign origin and never forwards forged XML", () => {
    const onXmlChange = vi.fn();
    const onRejectedMessage = vi.fn();
    render(<DrawioEmbed onXmlChange={onXmlChange} onRejectedMessage={onRejectedMessage} />);

    dispatchMessage("https://evil.example", { event: "save", xml: "<mxfile>forged</mxfile>" });
    dispatchMessage("http://localhost:9999", { event: "export", format: "xml", xml: "<mxfile>forged</mxfile>" });

    expect(onRejectedMessage).toHaveBeenCalledTimes(2);
    expect(onRejectedMessage).toHaveBeenCalledWith("https://evil.example");
    expect(onXmlChange).not.toHaveBeenCalled();
    expect(screen.getByTestId("drawio-frame")).toHaveAttribute("data-ready", "false");
  });

  it("accepts init/save/export from the exact expected origin and posts with targetOrigin", () => {
    const onXmlChange = vi.fn();
    const onReady = vi.fn();
    const ref = createRef<DrawioEmbedHandle>();
    render(<DrawioEmbed ref={ref} initialXml="<mxfile>initial</mxfile>" onXmlChange={onXmlChange} onReady={onReady} />);

    const iframe = screen.getByTitle("Draw.io offline editor") as HTMLIFrameElement;
    const postMessage = vi.spyOn(iframe.contentWindow!, "postMessage");

    dispatchMessage(window.location.origin, { event: "init" });
    expect(onReady).toHaveBeenCalledTimes(1);
    expect(screen.getByTestId("drawio-frame")).toHaveAttribute("data-ready", "true");
    expect(postMessage).toHaveBeenCalledWith(
      JSON.stringify({ action: "load", xml: "<mxfile>initial</mxfile>" }),
      window.location.origin,
    );
    expect(postMessage.mock.calls.every((call) => call[1] === window.location.origin)).toBe(true);

    dispatchMessage(window.location.origin, { event: "save", xml: "<mxfile>saved</mxfile>" });
    expect(onXmlChange).toHaveBeenLastCalledWith("<mxfile>saved</mxfile>");

    dispatchMessage(window.location.origin, { event: "export", format: "xml", xml: "<mxfile>exported</mxfile>" });
    expect(onXmlChange).toHaveBeenLastCalledWith("<mxfile>exported</mxfile>");

    ref.current?.requestXml();
    expect(postMessage).toHaveBeenLastCalledWith(
      JSON.stringify({ action: "export", format: "xml" }),
      window.location.origin,
    );
  });

  it("sends an empty load action on init when the project has no diagram yet (v0)", () => {
    const ref = createRef<DrawioEmbedHandle>();
    render(<DrawioEmbed ref={ref} />);
    const iframe = screen.getByTitle("Draw.io offline editor") as HTMLIFrameElement;
    const postMessage = vi.spyOn(iframe.contentWindow!, "postMessage");

    dispatchMessage(window.location.origin, { event: "init" });

    expect(postMessage).toHaveBeenCalledWith(JSON.stringify({ action: "load", xml: "" }), window.location.origin);
    expect(screen.getByTestId("drawio-frame")).toHaveAttribute("data-ready", "true");
  });

  it("exposes a fit action that posts the Draw.io fit protocol with a bounded maxScale", () => {
    const ref = createRef<DrawioEmbedHandle>();
    render(<DrawioEmbed ref={ref} />);
    const iframe = screen.getByTitle("Draw.io offline editor") as HTMLIFrameElement;
    const postMessage = vi.spyOn(iframe.contentWindow!, "postMessage");
    dispatchMessage(window.location.origin, { event: "init" });

    ref.current?.fit();
    expect(postMessage).toHaveBeenLastCalledWith(
      JSON.stringify({ action: "fit", border: 16, maxScale: 1 }),
      window.location.origin,
    );
  });

  it("renders the drawio-frame light-canvas wrapper", () => {
    render(<DrawioEmbed />);
    expect(screen.getByTestId("drawio-frame")).toHaveClass("drawio-frame");
  });

  it("exports PNG and SVG images through postMessage and resolves only matching responses", async () => {
    const ref = createRef<DrawioEmbedHandle>();
    render(<DrawioEmbed ref={ref} />);
    const iframe = screen.getByTitle("Draw.io offline editor") as HTMLIFrameElement;
    const postMessage = vi.spyOn(iframe.contentWindow!, "postMessage");
    dispatchMessage(window.location.origin, { event: "init" });

    const pngPromise = ref.current!.exportImage("png");
    expect(postMessage).toHaveBeenLastCalledWith(
      JSON.stringify({ action: "export", format: "png" }),
      window.location.origin,
    );
    dispatchMessage(window.location.origin, { event: "export", format: "svg", data: "<svg>wrong</svg>" });
    dispatchMessage(window.location.origin, { event: "export", format: "png", data: "data:image/png;base64,AAA" });
    await expect(pngPromise).resolves.toEqual({ format: "png", data: "data:image/png;base64,AAA" });

    const svgPromise = ref.current!.exportImage("svg");
    expect(postMessage).toHaveBeenLastCalledWith(
      JSON.stringify({ action: "export", format: "svg", asText: true }),
      window.location.origin,
    );
    dispatchMessage(window.location.origin, { event: "export", format: "svg", data: "<svg xmlns=\"http://www.w3.org/2000/svg\"/>" });
    await expect(svgPromise).resolves.toEqual({ format: "svg", data: '<svg xmlns="http://www.w3.org/2000/svg"/>' });
  });

  it("does not crash when the iframe is clicked before init", () => {
    render(<DrawioEmbed />);
    const iframe = screen.getByTitle("Draw.io offline editor");
    expect(() => fireEvent.load(iframe)).not.toThrow();
  });
});
