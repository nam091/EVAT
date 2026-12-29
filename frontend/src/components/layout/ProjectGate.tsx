import type { ReactNode } from "react";
import { FolderSearch } from "lucide-react";
import { useProject } from "../../hooks/useProject";
import { navigate } from "../../lib/router";
import type { Project } from "../../lib/types";
import { Button, EmptyState, ErrorBanner, LoadingBlock } from "../ui";

export function ProjectGate({ projectId, children }: { projectId: string; children: (project: Project) => ReactNode }) {
  const { project, loading, error, reload } = useProject(projectId);

  if (loading) return <LoadingBlock label="Đang tải dự án…" />;
  if (error) {
    return (
      <div className="space-y-3">
        <ErrorBanner title="Không tải được dự án" message={error} action={<Button size="sm" onClick={() => void reload()}>Thử lại</Button>} />
        <Button variant="ghost" size="sm" onClick={() => navigate("/projects")}>
          Quay lại danh sách dự án
        </Button>
      </div>
    );
  }
  if (!project) {
    return (
      <EmptyState
        icon={<FolderSearch className="h-5 w-5" />}
        title="Không tìm thấy dự án"
        description="Dự án có thể đã bị xóa hoặc bạn không có quyền truy cập."
        action={<Button onClick={() => navigate("/projects")}>Về danh sách dự án</Button>}
      />
    );
  }
  return <>{children(project)}</>;
}
