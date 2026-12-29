import { useEffect } from "react";
import { AlertTriangle, Loader2, RefreshCw, ShieldAlert } from "lucide-react";

import { AppShell } from "./components/layout/AppShell";
import { IngestProgressWidget } from "./components/layout/IngestProgressWidget";
import { ToastViewport } from "./components/ui";
import { FocusModeProvider } from "./contexts/FocusModeContext";
import { IngestJobProvider } from "./contexts/IngestJobContext";
import { navigate, useHashRoute } from "./lib/router";
import { AdminHealth } from "./pages/AdminHealth";
import { AuditLogPage } from "./pages/AuditLogPage";
import { DiagramStudio } from "./pages/DiagramStudio";
import { FindingsBoard } from "./pages/FindingsBoard";
import { KpiDashboard } from "./pages/KpiDashboard";
import { LoginPage } from "./pages/LoginPage";
import { ProjectSettings } from "./pages/ProjectSettings";
import { ProjectsPage } from "./pages/ProjectsPage";
import { RiskOwnerSignoff } from "./pages/RiskOwnerSignoff";
import { TriageHub } from "./pages/TriageHub";
import { VerificationsPage } from "./pages/VerificationsPage";
import { useAuthStore } from "./stores/auth";
import { useProjectStore } from "./stores/project";

const PROJECT_TABS = ["diagram", "triage", "findings", "verifications", "kpi", "signoff", "settings"] as const;
type ProjectTab = (typeof PROJECT_TABS)[number];

function isProjectTab(value: string | undefined): value is ProjectTab {
  return value !== undefined && (PROJECT_TABS as readonly string[]).includes(value);
}

function ForbiddenCard({ title, detail }: { title: string; detail: string }) {
  return (
    <div className="rounded-card border border-subtle bg-surface p-6" data-testid="forbidden-card">
      <div className="flex items-center gap-2 text-high">
        <ShieldAlert size={20} strokeWidth={1.75} />
        <h1 className="text-card-title font-semibold">403 — Không có quyền truy cập</h1>
      </div>
      <p className="mt-2 text-body font-medium">{title}</p>
      <p className="mt-1 text-body text-muted">{detail}</p>
    </div>
  );
}

function LoadingScreen({ label }: { label: string }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas text-ink">
      <div className="flex items-center gap-2 text-body text-muted">
        <Loader2 size={18} strokeWidth={1.75} className="animate-spin" />
        {label}
      </div>
    </div>
  );
}

function ErrorScreen({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas px-4 text-ink">
      <div className="w-full max-w-md rounded-card border border-subtle bg-surface p-6">
        <div className="flex items-center gap-2 text-high">
          <AlertTriangle size={20} strokeWidth={1.75} />
          <h1 className="text-card-title font-semibold">Không xác thực được phiên</h1>
        </div>
        <p className="mt-2 break-words text-body text-muted">{message}</p>
        <button
          type="button"
          onClick={onRetry}
          className="mt-4 inline-flex items-center gap-1.5 rounded-md border border-subtle bg-surface px-3 py-1.5 text-body hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          <RefreshCw size={14} strokeWidth={1.75} /> Thử lại
        </button>
      </div>
    </div>
  );
}

export default function App() {
  const route = useHashRoute();
  const status = useAuthStore((state) => state.status);
  const me = useAuthStore((state) => state.me);
  const error = useAuthStore((state) => state.error);
  const init = useAuthStore((state) => state.init);
  const loadProjects = useProjectStore((state) => state.loadProjects);
  const selectProject = useProjectStore((state) => state.selectProject);
  const currentProjectId = useProjectStore((state) => state.currentProjectId);

  useEffect(() => {
    void init();
  }, [init]);

  useEffect(() => {
    if (status === "authenticated" && me && me.role !== "PLATFORM_ADMIN") {
      void loadProjects();
    }
  }, [status, me, loadProjects]);

  const [first, second, third] = route.segments;
  const routeProjectId = first === "projects" && second ? second : null;

  useEffect(() => {
    if (status !== "authenticated") return;
    if (routeProjectId && routeProjectId !== currentProjectId) {
      selectProject(routeProjectId);
    }
  }, [status, routeProjectId, currentProjectId, selectProject]);

  useEffect(() => {
    if (status !== "authenticated" || !me) return;
    if (route.path === "/" || route.path === "") {
      navigate(me.role === "PLATFORM_ADMIN" ? "/admin/health" : "/projects");
      return;
    }
    if (first === "projects" && second && !third) {
      navigate(`/projects/${second}/diagram`);
    }
  }, [status, me, route.path, first, second, third]);

  if (status === "loading") {
    return <LoadingScreen label="Đang kiểm tra phiên đăng nhập…" />;
  }
  if (status === "anonymous") {
    return (
      <>
        <LoginPage />
        <ToastViewport />
      </>
    );
  }
  if (status === "error" || !me) {
    return <ErrorScreen message={error ?? "Phiên đăng nhập không hợp lệ."} onRetry={() => void init()} />;
  }

  const isPlatformAdmin = me.role === "PLATFORM_ADMIN";
  const canReadAudit = me.role === "VA_LEAD";
  const canUseAi = me.role === "VA_LEAD" || me.role === "VA_ENGINEER";
  const canUseSettings = me.role === "VA_LEAD" || me.role === "VA_ENGINEER";

  let content: JSX.Element;
  if (first === "admin" && second === "health") {
    content = isPlatformAdmin ? (
      <AdminHealth />
    ) : (
      <ForbiddenCard title="Sức khỏe hệ thống & cấu hình" detail="Chỉ PLATFORM_ADMIN được truy cập khu vực quản trị hạ tầng." />
    );
  } else if (first === "audit") {
    content = canReadAudit ? (
      <AuditLogPage />
    ) : (
      <ForbiddenCard title="Audit Log" detail="Chỉ VA_LEAD được đọc Audit Log." />
    );
  } else if (first === "projects" && second) {
    if (isPlatformAdmin) {
      content = (
        <ForbiddenCard
          title="Khu vực dự án"
          detail="PLATFORM_ADMIN chỉ quản trị hạ tầng (/admin/health) và không truy cập dữ liệu dự án theo RBAC."
        />
      );
    } else if (isProjectTab(third)) {
      const pid = second;
      switch (third) {
        case "diagram":
          content = <DiagramStudio projectId={pid} />;
          break;
        case "triage":
          content = <TriageHub projectId={pid} />;
          break;
        case "findings":
          content = <FindingsBoard projectId={pid} />;
          break;
        case "verifications":
          content = <VerificationsPage projectId={pid} />;
          break;
        case "kpi":
          content = <KpiDashboard projectId={pid} />;
          break;
        case "signoff":
          content = <RiskOwnerSignoff projectId={pid} />;
          break;
        case "settings":
          content = canUseSettings ? (
            <ProjectSettings projectId={pid} initialTab="members" />
          ) : (
            <ForbiddenCard title="Cài đặt dự án" detail="Chỉ VA_LEAD và VA_ENGINEER được truy cập Cài đặt dự án." />
          );
          break;
      }
    } else if (third === "questions" || third === "unmapped" || third === "ai" || third === "members") {
      const pid = second;
      if (third === "ai") {
        content = canUseAi ? (
          <TriageHub projectId={pid} initialTab="ai" />
        ) : (
          <ForbiddenCard title="AI Advisory" detail="Chỉ VA_LEAD và VA_ENGINEER được dùng AI Advisory." />
        );
      } else if (third === "members") {
        content = canUseSettings ? (
          <ProjectSettings projectId={pid} initialTab="members" />
        ) : (
          <ForbiddenCard title="Cài đặt dự án" detail="Chỉ VA_LEAD và VA_ENGINEER được truy cập Cài đặt dự án." />
        );
      } else {
        content = <TriageHub projectId={pid} initialTab={third === "questions" ? "questions" : "unmapped"} />;
      }
    } else {
      content = <LoadingScreen label="Đang chuyển trang…" />;
    }
  } else if (first === "projects") {
    content = isPlatformAdmin ? (
      <ForbiddenCard
        title="Khu vực dự án"
        detail="PLATFORM_ADMIN chỉ quản trị hạ tầng (/admin/health) và không truy cập dữ liệu dự án theo RBAC."
      />
    ) : (
      <ProjectsPage />
    );
  } else {
    content = (
      <ForbiddenCard title="Không tìm thấy trang" detail={`Đường dẫn "${route.path}" không tồn tại trong ứng dụng.`} />
    );
  }

  return (
    <FocusModeProvider>
      <IngestJobProvider>
        <AppShell route={route}>{content}</AppShell>
        <IngestProgressWidget />
        <ToastViewport />
      </IngestJobProvider>
    </FocusModeProvider>
  );
}
