import { act, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { TOAST_MAX, TOAST_TTL_MS, toast, useToastStore } from "../../stores/toast";
import { ToastViewport } from "./Toast";

describe("ToastViewport", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    useToastStore.setState({ toasts: [] });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("anchors centered at the top edge, replaces same-kind toasts and keeps at most 2", () => {
    expect(TOAST_MAX).toBe(2);
    render(<ToastViewport />);
    act(() => {
      toast("info", "one");
      toast("info", "two");
      toast("info", "three");
    });
    const viewport = screen.getByTestId("toast-viewport");
    expect(viewport.className).toContain("top-2");
    expect(viewport.className).toContain("left-1/2");
    expect(viewport.className).toContain("-translate-x-1/2");
    expect(viewport.className).not.toContain("top-16");
    expect(viewport.className).not.toContain("right-4");
    expect(viewport.className).not.toContain("bottom-4");
    expect(viewport.className).toContain("max-w-sm");
    let items = screen.getAllByTestId("toast");
    expect(items).toHaveLength(1);
    expect(items[0].className).toContain("toast-item");
    expect(screen.queryByText("one")).not.toBeInTheDocument();
    expect(screen.queryByText("two")).not.toBeInTheDocument();
    expect(screen.getByText("three")).toBeInTheDocument();
    act(() => {
      toast("success", "saved");
      toast("error", "failed");
    });
    items = screen.getAllByTestId("toast");
    expect(items).toHaveLength(TOAST_MAX);
    expect(screen.queryByText("three")).not.toBeInTheDocument();
    expect(screen.getByText("saved")).toBeInTheDocument();
    expect(screen.getByText("failed")).toBeInTheDocument();
  });

  it("auto-dismisses each toast after 3 seconds with a 160ms exit animation", () => {
    expect(TOAST_TTL_MS).toBe(3000);
    render(<ToastViewport />);
    act(() => {
      toast("success", "Đã lưu");
    });
    expect(screen.getByText("Đã lưu")).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(TOAST_TTL_MS - 161);
    });
    expect(screen.getByTestId("toast")).toHaveAttribute("data-closing", "false");
    act(() => {
      vi.advanceTimersByTime(1);
    });
    expect(screen.getByTestId("toast")).toHaveAttribute("data-closing", "true");
    expect(screen.getByText("Đã lưu")).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(160);
    });
    expect(screen.queryByText("Đã lưu")).not.toBeInTheDocument();
  });

  it("renders title and message on one compact line and dismisses manually after the exit animation", () => {
    render(<ToastViewport />);
    act(() => {
      toast("error", "Lỗi", "Chi tiết");
    });
    const item = screen.getByTestId("toast");
    expect(item.textContent).toContain("Lỗi");
    expect(item.textContent).toContain("Chi tiết");
    expect(item.className).toContain("py-1.5");
    act(() => {
      screen.getByRole("button", { name: "Đóng thông báo" }).click();
    });
    expect(screen.getByTestId("toast")).toHaveAttribute("data-closing", "true");
    expect(screen.getByText("Lỗi")).toBeInTheDocument();
    act(() => {
      vi.advanceTimersByTime(160);
    });
    expect(screen.queryByText("Lỗi")).not.toBeInTheDocument();
  });
});
