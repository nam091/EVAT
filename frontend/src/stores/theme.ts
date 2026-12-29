import { create } from "zustand";

export type ThemeMode = "light" | "dark" | "system";
export type ResolvedTheme = "light" | "dark";

export const THEME_STORAGE_KEY = "vaa.theme";

const darkQuery =
  typeof window !== "undefined" && typeof window.matchMedia === "function"
    ? window.matchMedia("(prefers-color-scheme: dark)")
    : null;

function readStoredMode(): ThemeMode {
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "system") {
      return raw;
    }
  } catch {
    // localStorage can be unavailable (private mode / hardened browser)
  }
  return "system";
}

function resolveMode(mode: ThemeMode): ResolvedTheme {
  if (mode === "system") {
    return darkQuery?.matches ? "dark" : "light";
  }
  return mode;
}

function applyResolved(resolved: ResolvedTheme): void {
  if (typeof document === "undefined") {
    return;
  }
  document.documentElement.classList.toggle("dark", resolved === "dark");
  document.documentElement.dataset.theme = resolved;
}

interface ThemeState {
  mode: ThemeMode;
  resolved: ResolvedTheme;
  setMode: (mode: ThemeMode) => void;
  cycleMode: () => void;
}

const initialMode: ThemeMode = typeof window !== "undefined" ? readStoredMode() : "system";
const initialResolved: ResolvedTheme = resolveMode(initialMode);
applyResolved(initialResolved);

export const useThemeStore = create<ThemeState>((set, get) => ({
  mode: initialMode,
  resolved: initialResolved,
  setMode: (mode) => {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, mode);
    } catch {
      // ignore storage failures; theme still applies for this session
    }
    const resolved = resolveMode(mode);
    applyResolved(resolved);
    set({ mode, resolved });
  },
  cycleMode: () => {
    const order: ThemeMode[] = ["light", "dark", "system"];
    const next = order[(order.indexOf(get().mode) + 1) % order.length];
    get().setMode(next);
  },
}));

if (darkQuery) {
  const handleSystemChange = () => {
    const state = useThemeStore.getState();
    if (state.mode === "system") {
      const resolved = resolveMode("system");
      applyResolved(resolved);
      useThemeStore.setState({ resolved });
    }
  };
  if (typeof darkQuery.addEventListener === "function") {
    darkQuery.addEventListener("change", handleSystemChange);
  } else if (typeof darkQuery.addListener === "function") {
    darkQuery.addListener(handleSystemChange);
  }
}
