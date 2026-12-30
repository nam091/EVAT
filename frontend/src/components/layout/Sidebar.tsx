import { useCallback, useEffect, useRef, useState } from "react";
import {
  Check,
  ChevronDown,
  ClipboardCheck,
  FolderKanban,
  Gauge,
  LogOut,
  Moon,
  Settings,
  ShieldAlert,
  Sun,
  Waypoints,
} from "lucide-react";
import { navigate, useRoute } from "../../lib/router";
import { ROLE_SHORT_VI } from "../../lib/format";
import { api } from "../../lib/api";
import type { Project, ProjectStatus } from "../../lib/types";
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

const STATUS_DOT: Record<ProjectStatus, string> = {
  DRAFT: "bg-muted/50",
  ACTIVE: "bg-pass",
  TEST: "bg-warn",
  FINALIZED: "bg-primary",
};

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export function SidebarContent({ onNavigate }: { onNavigate?: () => void }) {
  const route = useRoute();
  const user = useAuthStore((s) => s.user);
  const logout = useAuthStore((s) => s.logout);
  const mode = useThemeStore((s) => s.mode);
  const toggleTheme = useThemeStore((s) => s.toggle);
  const project = useProjectStore((s) => s.project);
  const projectId = useProjectStore((s) => s.projectId);
  const isAdmin = user?.role === "PLATFORM_ADMIN";
  const [projects, setProjects] = useState<Project[]>([]);
  const [projectOpen, setProjectOpen] = useState(false);
  const [popoverState, setPopoverState] = useState<"closed" | "open">("closed");
  const projectRootRef = useRef<HTMLDivElement>(null);

  const loadProjects = useCallback(() => {
    if (!user || isAdmin) return;
    api.projects
      .list()
      .then((res) => setProjects(res.projects))
      .catch(() => setProjects([]));
  }, [user, isAdmin]);

  useEffect(() => {
    loadProjects();
  }, [loadProjects, projectId, route.path]);

  useEffect(() => {
    const onChanged = () => loadProjects();
    window.addEventListener("evat:projects-changed", onChanged);
    return () => window.removeEventListener("evat:projects-changed", onChanged);
  }, [loadProjects]);

  useEffect(() => {
    setProjectOpen(false);
  }, [route.path]);

  useEffect(() => {
    if (!projectOpen) {
      setPopoverState("closed");
      return;
    }
    const frame = window.requestAnimationFrame(() => setPopoverState("open"));
    const onPointer = (event: MouseEvent) => {
      if (projectRootRef.current && !projectRootRef.current.contains(event.target as Node)) setProjectOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setProjectOpen(false);
    };
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      window.cancelAnimationFrame(frame);
      document.removeEventListener("mousedown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [projectOpen]);

  const activePage = route.segments[0] === "projects" ? (route.segments[2] ?? "projects") : route.segments[0];
  const projectPage = ["ingest", "diagram", "stride", "verifications", "overview"].includes(activePage) ? activePage : "ingest";

  const go = (path: string) => {
    navigate(path);
    setProjectOpen(false);
    onNavigate?.();
  };

  const handleLogout = async () => {
    await logout();
    useProjectStore.getState().reset();
    navigate("/login");
  };

  const navItems = PROJECT_NAV.map((item) => {
    const needsProject = item.page !== null;
    const target = needsProject ? (projectId ? `/projects/${projectId}/${item.page}` : "") : "/projects";
    const active =
      item.key === "projects"
        ? route.segments[0] === "projects" && (activePage === "projects" || activePage === "ingest" || !route.segments[2])
        : route.segments[0] === "projects" && activePage === item.page;
    return { ...item, target, active, needsProject };
  });
  const activeNavIndex = navItems.findIndex((item) => item.active);
  const listProjects = project && projectId && !projects.some((item) => item.id === projectId) ? [project, ...projects] : projects;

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
            v2.3
          </span>
        </div>
      </div>

      {!isAdmin ? (
        <div className="px-3 pb-3">
          <label htmlFor="sidebar-project" className="sr-only">
            Chọn dự án
          </label>
          <div ref={projectRootRef} className="relative">
            <button
              type="button"
              id="sidebar-project"
              data-testid="sidebar-project-select"
              aria-haspopup="listbox"
              aria-expanded={projectOpen}
              onClick={() => setProjectOpen((value) => !value)}
              className="flex h-9 w-full items-center gap-2 rounded-lg border border-subtle bg-canvas/60 px-2.5 text-left text-[12px] font-medium text-ink outline-none transition-colors hover:border-primary/40 focus:border-primary"
              title={project ? `${project.name} · ${project.code}` : "Chọn dự án"}
            >
              <span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", project ? STATUS_DOT[project.status] : "bg-muted/40")} />
              <span className="min-w-0 flex-1 truncate">{project ? `${project.name} · ${project.code}` : "Chọn dự án…"}</span>
              <ChevronDown
                className={cn("h-3.5 w-3.5 shrink-0 text-muted transition-transform duration-[180ms]", projectOpen && "rotate-180")}
                aria-hidden
              />
            </button>
            {projectOpen ? (
              <div
                role="listbox"
                aria-label="Danh sách dự án"
                data-testid="sidebar-project-popover"
                data-state={popoverState}
                className="dropdown-panel absolute left-0 right-0 top-full z-50 mt-1 max-h-[280px] overflow-y-auto rounded-lg border border-subtle bg-surface p-1 shadow-xl"
              >
                <button
                  type="button"
                  role="option"
                  aria-selected={!projectId}
                  onClick={() => go("/projects")}
                  className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-[12px] text-muted transition-colors hover:bg-primary/5 hover:text-ink"
                >
                  <span className="h-1.5 w-1.5 rounded-full bg-muted/40" />
                  <span className="min-w-0 flex-1 truncate">Chọn dự án…</span>
                  {!projectId ? <Check className="h-3.5 w-3.5 text-primary" aria-hidden /> : null}
                </button>
                {listProjects.map((item) => {
                  const selected = item.id === projectId;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      onClick={() => go(`/projects/${item.id}/${projectPage}`)}
                      className={cn(
                        "flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-[12px] transition-colors",
                        selected ? "bg-primary/10 font-medium text-primary" : "text-ink hover:bg-primary/5",
                      )}
                    >
                      <span className={cn("h-1.5 w-1.5 shrink-0 rounded-full", STATUS_DOT[item.status] ?? "bg-muted/40")} />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate">{item.name}</span>
                        <span className="block truncate font-mono text-[10px] text-muted">{item.code}</span>
                      </span>
                      {selected ? <Check className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden /> : null}
                    </button>
                  );
                })}
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      <nav className="flex-1 overflow-y-auto px-3" aria-label="Điều hướng chính">
        {!isAdmin ? (
          <div className="relative space-y-0.5">
            {activeNavIndex >= 0 ? (
              <span
                aria-hidden
                data-testid="sidebar-nav-indicator"
                className="sidebar-nav-indicator pointer-events-none absolute inset-x-0 top-0 h-9 rounded-lg bg-primary/10"
                style={{ transform: `translateY(${activeNavIndex * 38}px)` }}
              />
            ) : null}
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.key}
                  type="button"
                  disabled={item.needsProject && !item.target}
                  title={item.needsProject && !item.target ? "Chọn một dự án trước" : undefined}
                  onClick={() => item.target && go(item.target)}
                  data-testid={`nav-${item.key}`}
                  aria-current={item.active ? "page" : undefined}
                  className={cn(
                    "relative z-10 flex h-9 w-full items-center gap-2.5 rounded-lg px-3 text-left text-[13px] font-medium transition-colors duration-[180ms]",
                    item.active ? "text-primary" : "text-muted hover:bg-primary/5 hover:text-ink",
                    item.needsProject && !item.target && "cursor-not-allowed opacity-45 hover:bg-transparent hover:text-muted",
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
          <span key={mode} className="theme-icon-rotate">
            {mode === "dark" ? <Sun className="h-4 w-4" aria-hidden /> : <Moon className="h-4 w-4" aria-hidden />}
          </span>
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
