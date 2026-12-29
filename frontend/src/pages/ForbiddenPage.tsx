import { Compass, Lock } from "lucide-react";
import { navigate } from "../lib/router";
import { Button, EmptyState } from "../components/ui";

export function ForbiddenPage({
  title,
  message,
  actionLabel,
  actionPath,
}: {
  title: string;
  message: string;
  actionLabel: string;
  actionPath: string;
}) {
  return (
    <div className="flex min-h-[60vh] items-center justify-center">
      <div className="w-full max-w-lg rounded-card border border-subtle bg-surface p-6 shadow-sm" data-testid="forbidden-page">
        <EmptyState
          icon={<Lock className="h-5 w-5" />}
          title={title}
          description={message}
          action={
            <Button variant="primary" onClick={() => navigate(actionPath)}>
              {actionLabel}
            </Button>
          }
        />
        <p className="mt-2 text-center font-mono text-[10px] text-muted">HTTP 403 · RBAC enforced</p>
      </div>
    </div>
  );
}

export function NotFoundPage() {
  return (
    <div className="flex min-h-[60vh] items-center justify-center">
      <div className="w-full max-w-lg rounded-card border border-subtle bg-surface p-6 shadow-sm">
        <EmptyState
          icon={<Compass className="h-5 w-5" />}
          title="Không tìm thấy trang"
          description="Đường dẫn không tồn tại hoặc đã bị thay đổi. Hãy quay về danh sách dự án để tiếp tục."
          action={
            <Button variant="primary" onClick={() => navigate("/projects")}>
              Về danh sách dự án
            </Button>
          }
        />
      </div>
    </div>
  );
}
