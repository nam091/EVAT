import { useEffect, useState, type ReactNode } from "react";
import {
  ChevronDown,
  ClipboardCheck,
  FolderKanban,
  Gauge,
  LogOut,
  Menu,
  Moon,
  Settings,
  ShieldAlert,
  Sun,
  Waypoints,
  X,
} from "lucide-react";
import { navigate, useRoute } from "../../lib/router";
import { ROLE_SHORT_VI } from "../../lib/format";
import { api } from "../../lib/api";
import type { Project } from "../../lib/types";
import { useAuthStore } from "../../stores/auth";
import { useProjectStore } from "../../stores/project";
import { useThemeStore } from "../../stores/theme";
import { cn } from "../ui/cn";

const PROJECT_NAV = [
  { key: "projects", label: "Dự án & Nạp dữ liệu", icon: FolderKanban, page: null as string | null },
  { key: "diagram", label: "Sơ đồ DFD", icon: Waypoints, page: "diagram" },
  { key: "stride", label: "Rủi ro & STRIDE", icon: ShieldAlert, page: "stride" },
  { key: "verifications", label: "Xác minh & Tồn dư", icon: ClipboardCheck, page: "verifications" },
  { key: "overview", label: "Tổng quan & Retest", icon: Gauge, page: "overview" },
];

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

function SidebarContent({ onNavigate }: { onNavigate?: () => void }) {
  const route = useRoute();
  const user = useAuthStore((s) => s.user);
  const logout = useAuthStore((s) => s.logout);
  const mode = useThemeStore((s) => s.mode);
  const toggleTheme = useThemeStore((s) => s.toggle);
  const project = useProjectStore((s) => s.project);
  const projectId = useProjectStore((s) => s.projectId);
  const isAdmin = user?.role === "PLATFORM_ADMIN";
  const [projects, setProjects] = useState<Project[]>([]);

  useEffect(() => {
    if (!user || isAdmin) return;
    let cancelled = false;
    api.projects
      .list()
      .then((res) => {
        if (!cancelled) setProjects(res.projects);
      })
      .catch(() => {
        if (!cancelled) setProjects([]);
      });
    return () => {
      cancelled = true;
    };
  }, [user, isAdmin, projectId, route.path]);

  const activePage = route.segments[0] === "projects" ? (route.segments[2] ?? "projects") : route.segments[0];
  const projectPage = ["ingest", "diagram", "stride", "verifications", "overview"].includes(activePage) ? activePage : "ingest";

  const go = (path: string) => {
    navigate(path);
    onNavigate?.();
  };

  const handleLogout = async () => {
    await logout();
    useProjectStore.getState().reset();
    navigate("/login");
  };

  return (
    <div className="flex h-full flex-col bg-sidebar">
      <div className="flex items-center gap-2.5 px-4 pb-4 pt-5">
        <span className="sidebar-logo-tile h-9 w-9 shrink-0">
          <img src="/evat-logo.png" alt="EVAT" className="h-7 w-7 object-contain" />
        </span>
        <div className="flex min-w-0 items-center gap-2">
          <p className="text-[17px] font-bold leading-none tracking-tight text-ink">EVAT</p>
          <span
            className="rounded-full border border-subtle bg-canvas px-1.5 py-0.5 font-mono text-[9px] font-semibold leading-none text-muted"
            data-testid="sidebar-version"
          >
            v2.2
          </span>
        </div>
      </div>

      {!isAdmin ? (
        <div className="px-3 pb-3">
          <label htmlFor="sidebar-project" className="sr-only">
            Chọn dự án
          </label>
          <div className="relative">
            <select
              id="sidebar-project"
              data-testid="sidebar-project-select"
              value={projectId ?? ""}
              onChange={(event) => {
                const next = event.target.value;
                if (next) go(`/projects/${next}/${projectPage}`);
                else go("/projects");
              }}
              className="h-9 w-full appearance-none truncate rounded-lg border border-subtle bg-canvas/60 pl-2.5 pr-7 text-[12px] font-medium text-ink outline-none transition-colors hover:border-primary/40 focus:border-primary"
              title={project ? `${project.name} · ${project.code}` : "Chọn dự án"}
            >
              <option value="">Chọn dự án…</option>
              {projects.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name} · {item.code}
                </option>
              ))}
              {project && projectId && !projects.some((item) => item.id === projectId) ? (
                <option value={projectId}>
                  {project.name} · {project.code}
                </option>
              ) : null}
            </select>
            <ChevronDown className="pointer-events-none absolute right-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" aria-hidden />
          </div>
        </div>
      ) : null}

      <nav className="flex-1 space-y-0.5 overflow-y-auto px-3" aria-label="Điều hướng chính">
        {!isAdmin ? (
          <div className="space-y-0.5">
            {PROJECT_NAV.map((item) => {
              const Icon = item.icon;
              const needsProject = item.page !== null;
              const target = needsProject ? (projectId ? `/projects/${projectId}/${item.page}` : "") : "/projects";
              const active =
                item.key === "projects"
                  ? route.segments[0] === "projects" && (activePage === "projects" || activePage === "ingest" || !route.segments[2])
                  : route.segments[0] === "projects" && activePage === item.page;
              return (
                <button
                  key={item.key}
                  type="button"
                  disabled={needsProject && !target}
                  title={needsProject && !target ? "Chọn một dự án trước" : undefined}
                  onClick={() => target && go(target)}
                  data-testid={`nav-${item.key}`}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-[13px] font-medium transition-colors",
                    active
                      ? "bg-primary/10 text-primary"
                      : "text-muted hover:bg-primary/5 hover:text-ink",
                    needsProject && !target && "cursor-not-allowed opacity-45 hover:bg-transparent hover:text-muted",
                  )}
                >
                  <Icon className="h-4 w-4 shrink-0" aria-hidden />
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </div>
        ) : null}
      </nav>

      <div className="mt-auto space-y-1 border-t border-subtle px-3 py-3">
        {isAdmin ? (
          <button
            type="button"
            onClick={() => go("/admin")}
            data-testid="nav-admin-bottom"
            aria-current={route.segments[0] === "admin" ? "page" : undefined}
            className={cn(
              "flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-[13px] font-medium transition-colors",
              route.segments[0] === "admin" ? "bg-primary/10 text-primary" : "text-muted hover:bg-primary/5 hover:text-ink",
            )}
          >
            <Settings className="h-4 w-4" aria-hidden />
            Quản trị nền tảng
          </button>
        ) : null}
        <button
          type="button"
          onClick={toggleTheme}
          data-testid="theme-toggle"
          className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-[13px] font-medium text-muted transition-colors hover:bg-primary/5 hover:text-ink"
          aria-label={mode === "dark" ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối"}
        >
          {mode === "dark" ? <Sun className="h-4 w-4" aria-hidden /> : <Moon className="h-4 w-4" aria-hidden />}
          {mode === "dark" ? "Giao diện sáng" : "Giao diện tối"}
        </button>

        {user ? (
          <div className="flex items-center gap-2.5 rounded-lg px-2 py-2">
            <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-primary/15 text-[11px] font-bold text-primary">
              {initials(user.display_name || user.username)}
            </span>
            <div className="min-w-0 flex-1">
              <p className="truncate text-[12px] font-semibold text-ink">{user.display_name || user.username}</p>
              <p className="truncate text-[10px] text-muted">{ROLE_SHORT_VI[user.role]}</p>
            </div>
            <button
              type="button"
              onClick={handleLogout}
              data-testid="logout-button"
              title="Đăng xuất"
              aria-label="Đăng xuất"
              className="rounded-md p-1.5 text-muted transition-colors hover:bg-danger/10 hover:text-danger"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        ) : null}
      </div>
    </div>
  );
}

export function AppShell({ children, flush = false }: { children: ReactNode; flush?: boolean }) {
  const route = useRoute();
  const user = useAuthStore((s) => s.user);
  const loadProject = useProjectStore((s) => s.load);
  const [mobileOpen, setMobileOpen] = useState(false);

  const routeProjectId = route.segments[0] === "projects" && route.segments[1] ? route.segments[1] : null;

  useEffect(() => {
    if (user && user.role !== "PLATFORM_ADMIN" && routeProjectId) {
      void loadProject(routeProjectId);
    }
  }, [routeProjectId, user, loadProject]);

  useEffect(() => {
    setMobileOpen(false);
  }, [route.path]);

  return (
    <div className="flex h-screen overflow-hidden bg-canvas" data-testid="app-shell">
      <aside
        className="hidden h-screen w-[228px] shrink-0 overflow-y-auto border-r border-subtle lg:block"
        data-testid="sidebar"
      >
        <SidebarContent />
      </aside>

      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div className="absolute inset-0 bg-slate-950/45" onClick={() => setMobileOpen(false)} aria-hidden />
          <aside className="relative h-full w-[260px] overflow-y-auto border-r border-subtle shadow-2xl">
            <button
              type="button"
              onClick={() => setMobileOpen(false)}
              aria-label="Đóng menu"
              className="absolute right-3 top-4 rounded-md p-1 text-muted hover:bg-primary/5 hover:text-ink"
            >
              <X className="h-4 w-4" />
            </button>
            <SidebarContent onNavigate={() => setMobileOpen(false)} />
          </aside>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="flex items-center gap-2 border-b border-subtle bg-surface px-4 py-2.5 lg:hidden">
          <button
            type="button"
            onClick={() => setMobileOpen(true)}
            aria-label="Mở menu"
            className="rounded-md p-1.5 text-muted hover:bg-primary/5 hover:text-ink"
          >
            <Menu className="h-5 w-5" />
          </button>
          <span className="sidebar-logo-tile h-7 w-7">
            <img src="/evat-logo.png" alt="" className="h-6 w-6 object-contain" />
          </span>
          <span className="text-sm font-bold text-ink">EVAT</span>
        </div>
        {flush ? (
          <main className="flex h-screen min-h-0 min-w-0 flex-1 flex-col overflow-hidden" data-testid="app-main">
            {children}
          </main>
        ) : (
          <main
            className="h-screen min-h-0 min-w-0 flex-1 overflow-y-auto [scrollbar-gutter:stable]"
            data-testid="app-main"
          >
            <div className="page-enter mx-auto w-full max-w-[1560px] p-5 lg:p-6">{children}</div>
          </main>
        )}
      </div>
    </div>
  );
}
