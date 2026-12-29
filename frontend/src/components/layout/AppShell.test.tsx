import { useState } from "react";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { FocusModeProvider, useFocusMode } from "../../contexts/FocusModeContext";
import { apiFetch } from "../../lib/api";
import { useAuthStore } from "../../stores/auth";
import { useProjectStore } from "../../stores/project";
import { useThemeStore } from "../../stores/theme";
import { useTriageStore } from "../../stores/triage";
import { AppShell } from "./AppShell";

vi.mock("../../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

function StatefulChild() {
  const [value, setValue] = useState("");
  return (
    <div data-testid="page-child">
      <input data-testid="stateful-input" value={value} onChange={(event) => setValue(event.target.value)} />
    </div>
  );
}

function Harness() {
  const { setFocusMode } = useFocusMode();
  return (
    <>
      <button type="button" data-testid="enter-focus" onClick={() => setFocusMode(true)}>
        enter
      </button>
      <button type="button" data-testid="exit-focus" onClick={() => setFocusMode(false)}>
        exit
      </button>
      <AppShell route={{ path: "/projects", segments: ["projects"], query: new URLSearchParams() }}>
        <StatefulChild />
      </AppShell>
    </>
  );
}

beforeEach(() => {
  mockedFetch.mockReset();
  mockedFetch.mockResolvedValue([]);
  useAuthStore.setState({
    status: "authenticated",
    tokens: null,
    error: null,
    me: {
      subject: "user-va-lead",
      username: "va-lead",
      email: "va-lead@example.local",
      role: "VA_LEAD",
      tenant_id: "tenant-a",
      project_ids: [PID],
      permissions: { write_project_data: true, read_project_data: true, approve_risk_acceptance: true, view_exploit_notes: true },
    },
  });
  useProjectStore.setState({
    projects: [
      {
        project_id: PID,
        tenant_id: "tenant-a",
        name: "Payments",
        ai_policy: "DISABLED",
        glossary_terms: [],
        created_at: "2026-12-25T10:00:00Z",
        updated_at: "2026-12-25T10:00:00Z",
      },
    ],
    currentProjectId: PID,
    loading: false,
    error: null,
  });
  useThemeStore.setState({ mode: "light", resolved: "light" });
  useTriageStore.setState({ counts: { questions: 0, unmapped: 0, ai: 0 } });
});

describe("AppShell global topbar", () => {
  it("collapses theme controls and logout into one user popover", async () => {
    render(
      <FocusModeProvider>
        <Harness />
      </FocusModeProvider>,
    );
    expect(screen.getByTestId("global-topbar")).toBeInTheDocument();
    if (screen.getByTestId("sidebar").getAttribute("data-collapsed") === "true") {
      fireEvent.click(screen.getByTestId("sidebar-toggle"));
    }
    expect(screen.getByTestId("sidebar")).toHaveTextContent("v4.6.0 · Air-gapped");
    const button = screen.getByTestId("user-menu-button");
    expect(button.textContent).toContain("va-lead");
    expect(button.textContent).toContain("VA_LEAD");
    expect(screen.queryByTestId("theme-light")).not.toBeInTheDocument();
    expect(screen.queryByTestId("theme-dark")).not.toBeInTheDocument();
    expect(screen.queryByTestId("theme-system")).not.toBeInTheDocument();
    expect(screen.queryByTestId("logout-button")).not.toBeInTheDocument();

    fireEvent.click(button);
    expect(screen.getByTestId("user-menu-panel")).toBeInTheDocument();
    expect(screen.getByTestId("theme-light")).toBeInTheDocument();
    expect(screen.getByTestId("theme-dark")).toBeInTheDocument();
    expect(screen.getByTestId("theme-system")).toBeInTheDocument();
    expect(screen.getByTestId("logout-button")).toBeInTheDocument();

    fireEvent.click(screen.getByTestId("theme-dark"));
    expect(useThemeStore.getState().mode).toBe("dark");
    expect(screen.getByTestId("theme-dark")).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(screen.getByTestId("theme-light"));
    expect(useThemeStore.getState().mode).toBe("light");
    await waitFor(() => expect(mockedFetch).toHaveBeenCalled());
  });

  it("hides sidebar and global topbar while focus mode is active without remounting the page", async () => {
    render(
      <FocusModeProvider>
        <Harness />
      </FocusModeProvider>,
    );
    await waitFor(() => expect(mockedFetch).toHaveBeenCalled());
    expect(screen.getByTestId("sidebar")).toBeInTheDocument();
    expect(screen.getByTestId("global-topbar")).toBeInTheDocument();
    fireEvent.change(screen.getByTestId("stateful-input"), { target: { value: "keep-state" } });
    fireEvent.click(screen.getByTestId("enter-focus"));
    expect(screen.queryByTestId("sidebar")).not.toBeInTheDocument();
    expect(screen.queryByTestId("global-topbar")).not.toBeInTheDocument();
    expect(screen.getByTestId("page-child")).toBeInTheDocument();
    expect(screen.getByTestId("stateful-input")).toHaveValue("keep-state");
    expect(document.querySelector('[data-focus-mode="true"]')).not.toBeNull();
    fireEvent.click(screen.getByTestId("exit-focus"));
    expect(screen.getByTestId("sidebar")).toBeInTheDocument();
    expect(screen.getByTestId("global-topbar")).toBeInTheDocument();
    expect(screen.getByTestId("stateful-input")).toHaveValue("keep-state");
  });
});
