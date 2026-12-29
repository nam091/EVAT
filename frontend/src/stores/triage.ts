import { create } from "zustand";

import { apiFetch } from "../lib/api";

export interface TriageCounts {
  questions: number;
  unmapped: number;
  ai: number;
}

interface TriageState {
  counts: TriageCounts;
  setCounts: (partial: Partial<TriageCounts>) => void;
  reset: () => void;
  refresh: (projectId: string | null, role: string | undefined, aiEnabled?: boolean) => Promise<void>;
}

const EMPTY: TriageCounts = { questions: 0, unmapped: 0, ai: 0 };

export const useTriageStore = create<TriageState>((set) => ({
  counts: EMPTY,
  setCounts: (partial) => set((state) => ({ counts: { ...state.counts, ...partial } })),
  reset: () => set({ counts: EMPTY }),
  refresh: async (projectId, role, aiEnabled = false) => {
    if (!projectId || !role || role === "PLATFORM_ADMIN") {
      set({ counts: EMPTY });
      return;
    }
    const canUseAi = (role === "VA_LEAD" || role === "VA_ENGINEER") && aiEnabled;
    const [questions, unmapped, ai] = await Promise.allSettled([
      apiFetch<{ questions?: unknown[] }>(`/projects/${projectId}/questions`),
      apiFetch<unknown[]>(`/projects/${projectId}/unmapped`),
      canUseAi ? apiFetch<unknown[]>(`/projects/${projectId}/ai/proposals?status=PENDING_REVIEW`) : Promise.resolve([]),
    ]);
    set({
      counts: {
        questions: questions.status === "fulfilled" ? (questions.value.questions?.length ?? 0) : 0,
        unmapped:
          unmapped.status === "fulfilled" && Array.isArray(unmapped.value)
            ? unmapped.value.filter((item) => (item as { status?: string }).status === "OPEN").length
            : 0,
        ai: ai.status === "fulfilled" && Array.isArray(ai.value) ? ai.value.length : 0,
      },
    });
  },
}));
