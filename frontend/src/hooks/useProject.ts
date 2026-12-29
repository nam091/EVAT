import { useEffect } from "react";
import { useProjectStore } from "../stores/project";

export function useProject(projectId: string) {
  const project = useProjectStore((s) => s.project);
  const storeProjectId = useProjectStore((s) => s.projectId);
  const loading = useProjectStore((s) => s.loading);
  const error = useProjectStore((s) => s.error);
  const load = useProjectStore((s) => s.load);
  const refresh = useProjectStore((s) => s.refresh);
  const updateLocal = useProjectStore((s) => s.updateLocal);

  useEffect(() => {
    void load(projectId);
  }, [projectId, load]);

  const current = project && storeProjectId === projectId ? project : null;
  const currentError = storeProjectId === projectId ? error : null;
  const isLoading = !current && !currentError && (loading || storeProjectId !== projectId || !error);

  return {
    project: current,
    loading: isLoading,
    error: currentError,
    refresh,
    updateLocal,
    reload: () => load(projectId, true),
  };
}
