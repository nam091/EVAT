import { useEffect } from "react";
import { Loader2 } from "lucide-react";
import { navigate, useRoute } from "./lib/router";
import { useAuthStore } from "./stores/auth";
import { applyThemeMode, useThemeStore } from "./stores/theme";
import { AppShell } from "./components/layout/AppShell";
import { ProjectGate } from "./components/layout/ProjectGate";
import { ToastHost } from "./components/ui";
import { AdminPage } from "./pages/AdminPage";
import { DiagramPage } from "./pages/DiagramPage";
import { ForbiddenPage, NotFoundPage } from "./pages/ForbiddenPage";
import { IngestPage } from "./pages/IngestPage";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ProjectsPage } from "./pages/ProjectsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { StridePage } from "./pages/StridePage";
import { VerificationsPage } from "./pages/VerificationsPage";

const PROJECT_PAGES = new Set(["ingest", "diagram", "stride", "verifications", "overview"]);

function SplashScreen({ label }: { label: string }) {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-4 bg-canvas" role="status">
      <span className="sidebar-logo-tile h-14 w-14">
        <img src="/evat-logo.png" alt="EVAT" className="h-12 w-12 object-contain" />
      </span>
      <div className="text-center">
        <p className="text-lg font-bold tracking-tight text-ink">EVAT</p>
        <p className="mt-1 flex items-center gap-1.5 text-xs text-muted">
          <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden />
          {label}
        </p>
      </div>
    </div>
  );
}

function AppRoutes() {
  const route = useRoute();
  const user = useAuthStore((s) => s.user);
  const status = useAuthStore((s) => s.status);
  const bootstrap = useAuthStore((s) => s.bootstrap);
  const clearSession = useAuthStore((s) => s.clearSession);

  useEffect(() => {
    applyThemeMode(useThemeStore.getState().mode);
    void bootstrap();
  }, [bootstrap]);

  useEffect(() => {
    const onUnauthorized = () => {
      clearSession();
      navigate("/login");
    };
    window.addEventListener("evat:unauthorized", onUnauthorized);
    return () => window.removeEventListener("evat:unauthorized", onUnauthorized);
  }, [clearSession]);

  useEffect(() => {
    if (status !== "ready") return;
    if (!user && route.path !== "/login") {
      navigate("/login");
      return;
    }
    if (user) {
      if (route.path === "/" || route.path === "/login") {
        navigate(user.role === "PLATFORM_ADMIN" ? "/admin" : "/projects");
        return;
      }
      if (route.segments[0] === "projects" && route.segments.length === 2) {
        navigate(`/projects/${route.segments[1]}/ingest`);
      }
    }
  }, [status, user, route.path, route.segments]);

  if (status !== "ready") return <SplashScreen label="Đang kiểm tra phiên đăng nhập…" />;
  if (!user) return <LoginPage />;

  if (route.path === "/" || route.path === "/login") return <SplashScreen label="Đang chuyển hướng…" />;

  if (user.role === "PLATFORM_ADMIN") {
    if (route.segments[0] === "admin") {
      return (
        <AppShell>
          <AdminPage />
        </AppShell>
      );
    }
    if (route.segments[0] === "settings") {
      return (
        <AppShell>
          <SettingsPage />
        </AppShell>
      );
    }
    return (
      <AppShell>
        <ForbiddenPage
          title="PLATFORM_ADMIN không truy cập dữ liệu dự án"
          message="Vai trò Quản trị nền tảng chỉ quản lý người dùng, cờ tính năng và audit hệ thống. Dữ liệu dự án bị cô lập theo RBAC và trả về HTTP 403."
          actionLabel="Về trang Quản trị"
          actionPath="/admin"
        />
      </AppShell>
    );
  }

  if (route.segments[0] === "admin") {
    return (
      <AppShell>
        <ForbiddenPage
          title="Không có quyền truy cập khu vực quản trị"
          message="Chỉ tài khoản PLATFORM_ADMIN được quản lý người dùng, cờ tính năng và audit toàn hệ thống."
          actionLabel="Về danh sách dự án"
          actionPath="/projects"
        />
      </AppShell>
    );
  }

  if (route.segments[0] === "settings") {
    return (
      <AppShell>
        <SettingsPage />
      </AppShell>
    );
  }

  if (route.segments[0] !== "projects") {
    return (
      <AppShell>
        <NotFoundPage />
      </AppShell>
    );
  }

  if (route.segments.length === 1) {
    return (
      <AppShell>
        <ProjectsPage />
      </AppShell>
    );
  }

  const projectId = route.segments[1];
  const page = route.segments[2] ?? "ingest";
  if (!PROJECT_PAGES.has(page)) {
    return (
      <AppShell>
        <NotFoundPage />
      </AppShell>
    );
  }

  if (page === "diagram") {
    return (
      <AppShell flush>
        <ProjectGate projectId={projectId}>{(project) => <DiagramPage project={project} />}</ProjectGate>
      </AppShell>
    );
  }

  return (
    <AppShell>
      <ProjectGate projectId={projectId}>
        {(project) => {
          if (page === "ingest") return <IngestPage project={project} />;
          if (page === "stride") return <StridePage project={project} />;
          if (page === "verifications") return <VerificationsPage project={project} />;
          return <OverviewPage project={project} />;
        }}
      </ProjectGate>
    </AppShell>
  );
}

export function App() {
  return (
    <>
      <AppRoutes />
      <ToastHost />
    </>
  );
}
