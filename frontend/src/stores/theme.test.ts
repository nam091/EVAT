import { beforeEach, describe, expect, it, vi } from "vitest";

function mockMatchMedia(matches: boolean) {
  const listeners: Array<() => void> = [];
  const mql = {
    matches,
    media: "(prefers-color-scheme: dark)",
    addEventListener: (_: string, cb: () => void) => listeners.push(cb),
    removeEventListener: () => undefined,
    addListener: (cb: () => void) => listeners.push(cb),
    removeListener: () => undefined,
    dispatch: () => listeners.forEach((cb) => cb()),
  };
  Object.defineProperty(window, "matchMedia", { value: vi.fn(() => mql), configurable: true, writable: true });
  return mql;
}

describe("theme store", () => {
  beforeEach(() => {
    vi.resetModules();
    window.localStorage.clear();
    document.documentElement.classList.remove("dark");
    delete document.documentElement.dataset.theme;
  });

  it("persists the chosen mode to localStorage[vaa.theme] and toggles .dark on html", async () => {
    mockMatchMedia(false);
    const { useThemeStore, THEME_STORAGE_KEY } = await import("./theme");
    expect(THEME_STORAGE_KEY).toBe("vaa.theme");

    useThemeStore.getState().setMode("dark");
    expect(window.localStorage.getItem("vaa.theme")).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(document.documentElement.dataset.theme).toBe("dark");

    useThemeStore.getState().setMode("light");
    expect(window.localStorage.getItem("vaa.theme")).toBe("light");
    expect(document.documentElement.classList.contains("dark")).toBe(false);
    expect(document.documentElement.dataset.theme).toBe("light");
  });

  it("resolves system mode from prefers-color-scheme", async () => {
    mockMatchMedia(true);
    const { useThemeStore } = await import("./theme");
    useThemeStore.getState().setMode("system");
    expect(useThemeStore.getState().resolved).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
    expect(window.localStorage.getItem("vaa.theme")).toBe("system");
  });

  it("restores the stored mode on module load", async () => {
    mockMatchMedia(false);
    window.localStorage.setItem("vaa.theme", "dark");
    const { useThemeStore } = await import("./theme");
    expect(useThemeStore.getState().mode).toBe("dark");
    expect(useThemeStore.getState().resolved).toBe("dark");
    expect(document.documentElement.classList.contains("dark")).toBe(true);
  });

  it("cycles light -> dark -> system -> light", async () => {
    mockMatchMedia(false);
    const { useThemeStore } = await import("./theme");
    useThemeStore.getState().setMode("light");
    useThemeStore.getState().cycleMode();
    expect(useThemeStore.getState().mode).toBe("dark");
    useThemeStore.getState().cycleMode();
    expect(useThemeStore.getState().mode).toBe("system");
    useThemeStore.getState().cycleMode();
    expect(useThemeStore.getState().mode).toBe("light");
  });
});
