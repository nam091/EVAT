import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { apiFetch } from "../lib/api";
import { useAuthStore } from "../stores/auth";
import { useProjectStore, type Project } from "../stores/project";
import { useToastStore } from "../stores/toast";
import { ProjectsPage } from "./ProjectsPage";

vi.mock("../lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../lib/api")>();
  return { ...actual, apiFetch: vi.fn() };
});

const mockedFetch = vi.mocked(apiFetch);
const PID = "11111111-1111-4111-8111-111111111111";

const PROJECT: Project = {
  project_id: PID,
  tenant_id: "tenant-a",
  name: "Payments",
  ai_policy: "DISABLED",
  glossary_terms: [],
  created_at: "2026-12-25T10:00:00Z",
  updated_at: "2026-12-25T10:00:00Z",
};

beforeEach(() => {
  mockedFetch.mockReset();
  useToastStore.setState({ toasts: [] });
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
    projects: [PROJECT],
    currentProjectId: PID,
    loading: false,
    error: null,
  });
});

describe("ProjectsPage minimal header and row actions", () => {
  it("keeps refresh in the header more menu and project actions in the row more menu", async () => {
    mockedFetch.mockImplementation(async (path, options) => {
      if (path === "/projects" && !options) return [PROJECT];
      if (path === `/projects/${PID}` && options?.method === "PATCH") {
        const body = JSON.parse(String(options.body)) as { name?: string };
        return { ...PROJECT, name: body.name ?? PROJECT.name };
      }
      throw new Error(`unexpected ${path}`);
    });
    render(<ProjectsPage />);
    expect(await screen.findByRole("heading", { name: "Dự án" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Tạo dự án" })).toBeInTheDocument();
    expect(screen.queryByTestId("projects-refresh")).not.toBeInTheDocument();
    fireEvent.click(screen.getByTestId("projects-more-menu"));
    expect(screen.getByTestId("projects-refresh")).toBeInTheDocument();
    fireEvent.keyDown(document, { key: "Escape" });

    fireEvent.click(screen.getByTestId(/^project-row-more-/));
    expect(screen.getByTestId(/^project-open-settings-/)).toBeInTheDocument();
    fireEvent.click(screen.getByTestId(/^project-rename-/));
    const dialog = await screen.findByRole("dialog", { name: "Đổi tên dự án" });
    fireEvent.change(screen.getByTestId("project-rename-input"), { target: { value: "Payments 2" } });
    fireEvent.click(screen.getByRole("button", { name: "Lưu tên mới" }));
    await waitFor(() =>
      expect(mockedFetch).toHaveBeenCalledWith(`/projects/${PID}`, {
        method: "PATCH",
        body: JSON.stringify({ name: "Payments 2" }),
      }),
    );
    expect(useToastStore.getState().toasts.at(-1)?.title).toBe("Đã đổi tên dự án");
    await waitFor(() => expect(screen.queryByRole("dialog", { name: "Đổi tên dự án" })).not.toBeInTheDocument());
    expect(dialog).toBeTruthy();
  });
});
