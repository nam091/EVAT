import { create } from "zustand";
import { api, errorMessage, getToken, setToken } from "../lib/api";
import type { Flags, Role, User } from "../lib/types";

interface AuthState {
  user: User | null;
  flags: Flags;
  version: string;
  appName: string;
  status: "idle" | "loading" | "ready";
  login: (username: string, password: string) => Promise<User>;
  bootstrap: () => Promise<void>;
  logout: () => Promise<void>;
  clearSession: () => void;
  setFlags: (flags: Partial<Flags>) => void;
}

export const defaultFlags: Flags = { enable_cloud_iac: false, enable_ai_advisory: false };

export const useAuthStore = create<AuthState>((set, get) => ({
  user: null,
  flags: defaultFlags,
  version: "",
  appName: "EVAT",
  status: "idle",
  async login(username, password) {
    const response = await api.auth.login(username, password);
    setToken(response.access_token);
    set({ user: response.user, status: "ready" });
    try {
      const me = await api.auth.me();
      set({ user: me.user, flags: me.flags, version: me.version, appName: me.app_name });
    } catch {
      // login itself succeeded; /auth/me will retry on next bootstrap
    }
    return response.user;
  },
  async bootstrap() {
    if (!getToken()) {
      set({ user: null, status: "ready" });
      return;
    }
    if (get().status === "loading") return;
    set({ status: "loading" });
    try {
      const me = await api.auth.me();
      set({ user: me.user, flags: me.flags, version: me.version, appName: me.app_name, status: "ready" });
    } catch (error) {
      if (!getToken()) set({ user: null, status: "ready" });
      else set({ user: null, status: "ready" });
      void errorMessage(error);
    }
  },
  async logout() {
    try {
      await api.auth.logout();
    } catch {
      // stateless logout: ignore network errors
    }
    setToken(null);
    set({ user: null, status: "ready" });
  },
  clearSession() {
    setToken(null);
    set({ user: null, status: "ready" });
  },
  setFlags(flags) {
    set({ flags: { ...get().flags, ...flags } });
  },
}));

export function hasRole(user: User | null, roles: Role[]): boolean {
  return Boolean(user && roles.includes(user.role));
}

export function canWriteProject(user: User | null): boolean {
  return Boolean(user && (user.role === "VA_LEAD" || user.role === "VA_ENGINEER"));
}

export function isAdmin(user: User | null): boolean {
  return Boolean(user && user.role === "PLATFORM_ADMIN");
}
