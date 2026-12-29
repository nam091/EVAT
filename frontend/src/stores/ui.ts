import { create } from "zustand";

export const SIDEBAR_STORAGE_KEY = "vaa.sidebar";
export const SIDEBAR_DESKTOP_BREAKPOINT = 1280;

type StoredSidebar = "collapsed" | "expanded";

function readStored(): StoredSidebar | null {
  try {
    const value = window.localStorage.getItem(SIDEBAR_STORAGE_KEY);
    return value === "collapsed" || value === "expanded" ? value : null;
  } catch {
    return null;
  }
}

function viewportCollapsed(): boolean {
  return typeof window !== "undefined" && window.innerWidth < SIDEBAR_DESKTOP_BREAKPOINT;
}

function persist(collapsed: boolean): void {
  try {
    window.localStorage.setItem(SIDEBAR_STORAGE_KEY, collapsed ? "collapsed" : "expanded");
  } catch {
    // ignore storage failures
  }
}

interface UiState {
  sidebarCollapsed: boolean;
  sidebarTouched: boolean;
  toggleSidebar: () => void;
  setSidebarCollapsed: (collapsed: boolean) => void;
  syncSidebarForViewport: () => void;
}

export const useUiStore = create<UiState>((set, get) => ({
  sidebarCollapsed: readStored() !== null ? readStored() === "collapsed" : viewportCollapsed(),
  sidebarTouched: readStored() !== null,
  toggleSidebar: () => {
    const next = !get().sidebarCollapsed;
    persist(next);
    set({ sidebarCollapsed: next, sidebarTouched: true });
  },
  setSidebarCollapsed: (collapsed) => {
    persist(collapsed);
    set({ sidebarCollapsed: collapsed, sidebarTouched: true });
  },
  syncSidebarForViewport: () => {
    if (get().sidebarTouched) return;
    const next = viewportCollapsed();
    if (next !== get().sidebarCollapsed) set({ sidebarCollapsed: next });
  },
}));
