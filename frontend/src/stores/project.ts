import { create } from "zustand";

import { apiFetch } from "../lib/api";

export interface Project {
  project_id: string;
  tenant_id: string;
  name: string;
  ai_policy: string;
  glossary_terms: unknown[];
  created_at: string;
  updated_at: string;
}

const CURRENT_KEY = "vaa.project";

function readCurrent(): string | null {
  try {
    return window.localStorage.getItem(CURRENT_KEY);
  } catch {
    return null;
  }
}

interface ProjectState {
  projects: Project[];
  currentProjectId: string | null;
  loading: boolean;
  error: string | null;
  loadProjects: () => Promise<void>;
  selectProject: (projectId: string | null) => void;
  createProject: (name: string, aiPolicy: string) => Promise<Project>;
  updateProject: (projectId: string, payload: { name?: string; ai_policy?: string; glossary_terms?: string[] }) => Promise<Project>;
}

export const useProjectStore = create<ProjectState>((set, get) => ({
  projects: [],
  currentProjectId: readCurrent(),
  loading: false,
  error: null,

  loadProjects: async () => {
    set({ loading: true, error: null });
    try {
      const projects = await apiFetch<Project[]>("/projects");
      const current = get().currentProjectId;
      const stillExists = current && projects.some((p) => p.project_id === current);
      const nextCurrent = stillExists ? current : (projects[0]?.project_id ?? null);
      if (nextCurrent) {
        try {
          window.localStorage.setItem(CURRENT_KEY, nextCurrent);
        } catch {
          // ignore
        }
      }
      set({ projects, currentProjectId: nextCurrent, loading: false });
    } catch (error) {
      set({ loading: false, error: error instanceof Error ? error.message : String(error) });
    }
  },

  selectProject: (projectId) => {
    try {
      if (projectId) {
        window.localStorage.setItem(CURRENT_KEY, projectId);
      } else {
        window.localStorage.removeItem(CURRENT_KEY);
      }
    } catch {
      // ignore
    }
    set({ currentProjectId: projectId });
  },

  createProject: async (name, aiPolicy) => {
    const project = await apiFetch<Project>("/projects", {
      method: "POST",
      body: JSON.stringify({ name, ai_policy: aiPolicy }),
    });
    set((state) => ({ projects: [project, ...state.projects] }));
    get().selectProject(project.project_id);
    return project;
  },

  updateProject: async (projectId, payload) => {
    const project = await apiFetch<Project>(`/projects/${projectId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    });
    set((state) => ({ projects: state.projects.map((p) => (p.project_id === projectId ? project : p)) }));
    return project;
  },
}));
