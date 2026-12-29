import { create } from "zustand";

import { apiFetch, setApiAuth } from "../lib/api";
import {
  beginLogin,
  clearTokens,
  completeLogin,
  loadTokens,
  refreshTokens,
  type TokenSet,
} from "../lib/auth";

export interface Me {
  subject: string;
  username: string;
  email: string;
  role: string;
  tenant_id: string;
  project_ids: string[];
  permissions: Record<string, boolean>;
  features?: Record<string, boolean>;
}

type AuthStatus = "loading" | "anonymous" | "authenticated" | "error";

interface AuthState {
  status: AuthStatus;
  tokens: TokenSet | null;
  me: Me | null;
  error: string | null;
  init: () => Promise<void>;
  login: () => Promise<void>;
  logout: () => void;
  refreshMe: () => Promise<void>;
}

async function fetchMe(): Promise<Me> {
  return apiFetch<Me>("/auth/me");
}

export const useAuthStore = create<AuthState>((set, get) => ({
  status: "loading",
  tokens: null,
  me: null,
  error: null,

  init: async () => {
    set({ status: "loading", error: null });
    try {
      const search = window.location.search;
      if (search.includes("code=")) {
        const tokens = await completeLogin(search);
        window.history.replaceState({}, document.title, window.location.pathname + window.location.hash);
        if (tokens) {
          set({ tokens });
          const me = await fetchMe();
          await apiFetch("/auth/session", { method: "POST" }).catch(() => undefined);
          set({ status: "authenticated", me, tokens, error: null });
          return;
        }
      }
      const stored = loadTokens();
      if (!stored) {
        set({ status: "anonymous", tokens: null, me: null });
        return;
      }
      set({ tokens: stored });
      const me = await fetchMe();
      set({ status: "authenticated", me, tokens: stored, error: null });
    } catch (error) {
      clearTokens();
      set({
        status: "error",
        tokens: null,
        me: null,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  },

  login: async () => {
    await beginLogin();
  },

  logout: () => {
    clearTokens();
    set({ status: "anonymous", tokens: null, me: null, error: null });
  },

  refreshMe: async () => {
    if (!get().tokens) return;
    const me = await fetchMe();
    set({ me });
  },
}));

setApiAuth(
  () => useAuthStore.getState().tokens?.access_token ?? null,
  () => {
    const state = useAuthStore.getState();
    if (state.status === "authenticated") {
      state.logout();
    }
  },
);

export async function ensureFreshToken(): Promise<string | null> {
  const state = useAuthStore.getState();
  if (!state.tokens) return null;
  if (state.tokens.expires_at - Date.now() > 20_000) {
    return state.tokens.access_token;
  }
  const refreshed = await refreshTokens(state.tokens);
  if (refreshed) {
    useAuthStore.setState({ tokens: refreshed });
    return refreshed.access_token;
  }
  return state.tokens.access_token;
}
