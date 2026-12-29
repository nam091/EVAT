import { beforeEach, describe, expect, it, vi } from "vitest";

function setViewport(width: number) {
  Object.defineProperty(window, "innerWidth", { value: width, configurable: true, writable: true });
}

describe("ui store (sidebar)", () => {
  beforeEach(() => {
    vi.resetModules();
    window.localStorage.clear();
    setViewport(1440);
  });

  it("defaults to expanded on desktop and collapsed below the 1280px breakpoint", async () => {
    const { useUiStore, SIDEBAR_DESKTOP_BREAKPOINT } = await import("./ui");
    expect(SIDEBAR_DESKTOP_BREAKPOINT).toBe(1280);
    expect(useUiStore.getState().sidebarCollapsed).toBe(false);

    vi.resetModules();
    setViewport(1024);
    const narrow = await import("./ui");
    expect(narrow.useUiStore.getState().sidebarCollapsed).toBe(true);
  });

  it("toggles the icon rail and persists collapsed/expanded to localStorage[vaa.sidebar]", async () => {
    const { useUiStore, SIDEBAR_STORAGE_KEY } = await import("./ui");
    expect(SIDEBAR_STORAGE_KEY).toBe("vaa.sidebar");

    useUiStore.getState().toggleSidebar();
    expect(useUiStore.getState().sidebarCollapsed).toBe(true);
    expect(useUiStore.getState().sidebarTouched).toBe(true);
    expect(window.localStorage.getItem("vaa.sidebar")).toBe("collapsed");

    useUiStore.getState().toggleSidebar();
    expect(useUiStore.getState().sidebarCollapsed).toBe(false);
    expect(window.localStorage.getItem("vaa.sidebar")).toBe("expanded");
  });

  it("restores the stored sidebar state on module load", async () => {
    window.localStorage.setItem("vaa.sidebar", "collapsed");
    const { useUiStore } = await import("./ui");
    expect(useUiStore.getState().sidebarCollapsed).toBe(true);
    expect(useUiStore.getState().sidebarTouched).toBe(true);
  });

  it("auto-collapses on narrow viewports only until the user touches the toggle", async () => {
    const { useUiStore } = await import("./ui");
    setViewport(1024);
    useUiStore.getState().syncSidebarForViewport();
    expect(useUiStore.getState().sidebarCollapsed).toBe(true);
    expect(useUiStore.getState().sidebarTouched).toBe(false);

    setViewport(1440);
    useUiStore.getState().syncSidebarForViewport();
    expect(useUiStore.getState().sidebarCollapsed).toBe(false);

    useUiStore.getState().setSidebarCollapsed(true);
    setViewport(1440);
    useUiStore.getState().syncSidebarForViewport();
    expect(useUiStore.getState().sidebarCollapsed).toBe(true);
    expect(window.localStorage.getItem("vaa.sidebar")).toBe("collapsed");
  });
});
