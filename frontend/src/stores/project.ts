import { create } from "zustand";
import { api, errorMessage } from "../lib/api";
import type { Project } from "../lib/types";

interface ProjectState {
  projectId: string | null;
  project: Project | null;
  loading: boolean;
  error: string | null;
  load: (projectId: string, force?: boolean) => Promise<Project | null>;
  refresh: () => Promise<void>;
  updateLocal: (patch: Partial<Project>) => void;
  reset: () => void;
}

export const useProjectStore = create<ProjectState>((set, get) => ({
  projectId: null,
  project: null,
  loading: false,
  error: null,
  async load(projectId, force = false) {
    if (!force && get().projectId === projectId && get().project) return get().project;
    set({ projectId, loading: true, error: null, project: get().projectId === projectId ? get().project : null });
    try {
      const project = await api.projects.get(projectId);
      if (get().projectId === projectId) set({ project, loading: false });
      return project;
    } catch (error) {
      if (get().projectId === projectId) set({ loading: false, error: errorMessage(error), project: null });
      return null;
    }
  },
  async refresh() {
    const projectId = get().projectId;
    if (!projectId) return;
    try {
      const project = await api.projects.get(projectId);
      if (get().projectId === projectId) set({ project });
    } catch {
      // keep previous snapshot; page-level requests surface errors
    }
  },
  updateLocal(patch) {
    const project = get().project;
    if (project) set({ project: { ...project, ...patch } });
  },
  reset() {
    set({ projectId: null, project: null, loading: false, error: null });
  },
}));
