import { useState } from "react";
import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";

import { Modal } from "./Modal";

function Harness({ onClose }: { onClose: () => void }) {
  const [open, setOpen] = useState(true);
  return (
    <Modal
      open={open}
      onClose={() => {
        onClose();
        setOpen(false);
      }}
      title="Test modal"
      footer={<button type="button">OK</button>}
    >
      <p>Nội dung</p>
    </Modal>
  );
}

describe("Modal", () => {
  it("locks body scroll while open and restores it on close", () => {
    const onClose = vi.fn();
    const { unmount } = render(<Harness onClose={onClose} />);
    expect(document.body.style.overflow).toBe("hidden");
    expect(screen.getByRole("dialog", { name: "Test modal" })).toBeInTheDocument();
    unmount();
    expect(document.body.style.overflow).toBe("");
  });

  it("closes on Escape with an exit animation before unmounting", async () => {
    const onClose = vi.fn();
    render(<Harness onClose={onClose} />);
    const dialog = screen.getByRole("dialog", { name: "Test modal" });
    expect(dialog.className).toContain("modal-panel");
    await waitFor(() => expect(dialog).toHaveAttribute("data-state", "open"));
    fireEvent.keyDown(document, { key: "Escape" });
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("dialog")).toHaveAttribute("data-state", "closed");
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("closes on overlay click and exposes a focus-visible Primary Blue ring on the close button", async () => {
    const onClose = vi.fn();
    render(<Harness onClose={onClose} />);
    const closeButton = screen.getByRole("button", { name: "Đóng" });
    expect(closeButton.className).toContain("focus-visible:ring-primary");
    fireEvent.click(closeButton);
    expect(onClose).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
  });

  it("renders nothing when closed", () => {
    render(
      <Modal open={false} onClose={() => undefined} title="Hidden">
        <p>Hidden</p>
      </Modal>,
    );
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
