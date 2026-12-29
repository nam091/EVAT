import { act, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { useAnimatedPresence } from "./useAnimatedPresence";

function Harness({ open, exitDuration = 180 }: { open: boolean; exitDuration?: number }) {
  const presence = useAnimatedPresence(open, { duration: 180, exitDuration });
  return (
    <div
      data-testid="presence"
      data-mounted={presence.mounted ? "true" : "false"}
      data-visible={presence.visible ? "true" : "false"}
      data-reduced={presence.reducedMotion ? "true" : "false"}
    />
  );
}

function mockReducedMotion(matches: boolean) {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    configurable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches,
      media: query,
      onchange: null,
      addListener: vi.fn(),
      removeListener: vi.fn(),
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
}

describe("useAnimatedPresence", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    // restore jsdom default (no matchMedia)
    delete (window as unknown as { matchMedia?: unknown }).matchMedia;
  });

  it("mounts, becomes visible on the next frame, then keeps the DOM for exitDuration before unmounting", () => {
    vi.useFakeTimers();
    mockReducedMotion(false);
    const { rerender } = render(<Harness open />);
    const el = screen.getByTestId("presence");
    expect(el).toHaveAttribute("data-mounted", "true");
    expect(el).toHaveAttribute("data-visible", "false");
    expect(el).toHaveAttribute("data-reduced", "false");

    act(() => {
      vi.advanceTimersByTime(0);
    });
    expect(el).toHaveAttribute("data-visible", "true");

    rerender(<Harness open={false} exitDuration={180} />);
    expect(el).toHaveAttribute("data-mounted", "true");
    expect(el).toHaveAttribute("data-visible", "false");
    act(() => {
      vi.advanceTimersByTime(179);
    });
    expect(el).toHaveAttribute("data-mounted", "true");
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(el).toHaveAttribute("data-mounted", "false");
  });

  it("skips enter and exit delays when prefers-reduced-motion is set", () => {
    vi.useFakeTimers();
    mockReducedMotion(true);
    const { rerender } = render(<Harness open />);
    const el = screen.getByTestId("presence");
    expect(el).toHaveAttribute("data-mounted", "true");
    expect(el).toHaveAttribute("data-visible", "true");
    expect(el).toHaveAttribute("data-reduced", "true");

    rerender(<Harness open={false} />);
    expect(el).toHaveAttribute("data-mounted", "false");
    expect(el).toHaveAttribute("data-visible", "false");
  });

  it("does not mount when initially closed", () => {
    mockReducedMotion(false);
    render(<Harness open={false} />);
    expect(screen.getByTestId("presence")).toHaveAttribute("data-mounted", "false");
  });
});
