import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronsLeft,
  ChevronsRight,
  ClipboardCheck,
  FolderKanban,
  Gauge,
  LogOut,
  Moon,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  Sun,
  Waypoints,
} from "lucide-react";
import { navigate, useRoute } from "../../lib/router";
import { ROLE_LABELS } from "../../lib/format";
import { api } from "../../lib/api";
import type { Project, ProjectStatus } from "../../lib/types";
import { useAuthStore } from "../../stores/auth";
import { useProjectStore } from "../../stores/project";
import { useThemeStore } from "../../stores/theme";
import { cn } from "../ui/cn";

const SIDEBAR_COLLAPSED_KEY = "evat_sidebar_collapsed";

type NavKey = "projects" | "diagram" | "stride" | "verifications" | "overview" | "settings";
type NavItem = {
  key: NavKey;
  label: string;
  icon: typeof FolderKanban;
  page: string | null;
};

const NAV_GROUPS: { label: string; items: NavItem[] }[] = [
  {
    label: "Dữ liệu & Mô hình",
    items: [
      { key: "projects", label: "Dự án & Nạp dữ liệu", icon: FolderKanban, page: null },
      { key: "diagram", label: "Sơ đồ DFD", icon: Waypoints, page: "diagram" },
    ],
  },
  {
    label: "Đánh giá & Báo cáo",
    items: [
      { key: "stride", label: "Rủi ro & STRIDE", icon: ShieldAlert, page: "stride" },
      { key: "verifications", label: "Xác minh & Tồn dư", icon: ClipboardCheck, page: "verifications" },
      { key: "overview", label: "Tổng quan & Retest", icon: Gauge, page: "overview" },
    ],
  },
  {
    label: "Hệ thống",
    items: [{ key: "settings", label: "Cài đặt", icon: SlidersHorizontal, page: null }],
  },
];

const STATUS_DOT: Record<ProjectStatus, string> = {
  DRAFT: "bg-slate-400",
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

function readCollapsed(): boolean {
  try {
    return localStorage.getItem(SIDEBAR_COLLAPSED_KEY) === "1";
  } catch {
    return false;
  }
}

export function Sidebar() {
  const [collapsed, setCollapsed] = useState(readCollapsed);
  useEffect(() => {
    try {
      localStorage.setItem(SIDEBAR_COLLAPSED_KEY, collapsed ? "1" : "0");
    } catch {
      // ignore storage failures
    }
  }, [collapsed]);
  return (
    <aside
      data-testid="sidebar"
      data-collapsed={collapsed ? "true" : "false"}
      className={cn(
        "sticky top-0 hidden h-screen shrink-0 overflow-visible border-r border-slate-200/80 bg-slate-50/90 transition-[width] duration-[180ms] ease-out dark:border-slate-800/80 dark:bg-slate-950 lg:block",
        collapsed ? "w-[64px]" : "w-[240px]",
      )}
    >
      <SidebarContent collapsed={collapsed} onToggleCollapse={() => setCollapsed((value) => !value)} />
    </aside>
  );
}

export function SidebarContent({
  onNavigate,
  collapsed = false,
  onToggleCollapse,
}: {
  onNavigate?: () => void;
  collapsed?: boolean;
  onToggleCollapse?: () => void;
}) {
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
  const [badges, setBadges] = useState({ paths: 0, unverified: 0 });
  const [indicator, setIndicator] = useState<{ top: number; height: number } | null>(null);
  const projectRootRef = useRef<HTMLDivElement>(null);
  const navRef = useRef<HTMLDivElement>(null);
  const itemRefs = useRef<Partial<Record<NavKey, HTMLButtonElement | null>>>({});

  const loadProjects = useCallback(() => {
    if (!user || isAdmin) return;
    api.projects
      .list()
      .then((res) => setProjects(res.projects))
      .catch(() => setProjects([]));
  }, [user, isAdmin]);

  const loadBadges = useCallback(() => {
    if (!user || isAdmin || !projectId) {
      setBadges({ paths: 0, unverified: 0 });
      return;
    }
    api.overview
      .kpi(projectId)
      .then((res) => {
        setBadges({
          paths: Math.max(0, Number(res.attack?.total_paths ?? 0)),
          unverified: Math.max(0, Number(res.summary?.unverified_count ?? 0)),
        });
      })
      .catch(() => {
        // keep previous live badges when the background refresh fails
      });
  }, [user, isAdmin, projectId]);

  useEffect(() => {
    loadProjects();
  }, [loadProjects, projectId, route.path]);

  useEffect(() => {
    loadBadges();
  }, [loadBadges, route.path]);

  useEffect(() => {
    const onChanged = () => {
      loadProjects();
      loadBadges();
    };
    window.addEventListener("evat:projects-changed", onChanged);
    window.addEventListener("evat:data-changed", onChanged);
    return () => {
      window.removeEventListener("evat:projects-changed", onChanged);
      window.removeEventListener("evat:data-changed", onChanged);
    };
  }, [loadProjects, loadBadges]);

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

  const navItems = useMemo(
    () =>
      NAV_GROUPS.flatMap((group) =>
        group.items.map((item) => {
          const needsProject = item.page !== null;
          const target =
            item.key === "settings" ? "/settings" : needsProject ? (projectId ? `/projects/${projectId}/${item.page}` : "") : "/projects";
          const active =
            item.key === "settings"
              ? route.segments[0] === "settings"
              : item.key === "projects"
                ? route.segments[0] === "projects" && (activePage === "projects" || activePage === "ingest" || !route.segments[2])
                : route.segments[0] === "projects" && activePage === item.page;
          const badge =
            item.key === "diagram" ? badges.paths : item.key === "verifications" ? badges.unverified : 0;
          return { ...item, target, active, needsProject, badge };
        }),
      ),
    [activePage, badges.paths, badges.unverified, projectId, route.segments],
  );
  const activeItem = navItems.find((item) => item.active);
  const activeKey = activeItem?.key ?? null;
  const listProjects = project && projectId && !projects.some((item) => item.id === projectId) ? [project, ...projects] : projects;

  const updateIndicator = useCallback(() => {
    const container = navRef.current;
    const activeEl = activeKey ? itemRefs.current[activeKey] : null;
    if (!container || !activeEl) {
      setIndicator(null);
      return;
    }
    const top =
      activeEl.offsetParent === container
        ? activeEl.offsetTop
        : activeEl.getBoundingClientRect().top - container.getBoundingClientRect().top;
    const height = activeEl.offsetHeight;
    setIndicator((previous) =>
      previous && Math.abs(previous.top - top) < 0.1 && Math.abs(previous.height - height) < 0.1 ? previous : { top, height },
    );
  }, [activeKey]);

  useEffect(() => {
    const frame = window.requestAnimationFrame(updateIndicator);
    const observer = new ResizeObserver(updateIndicator);
    if (navRef.current) observer.observe(navRef.current);
    const activeEl = activeKey ? itemRefs.current[activeKey] : null;
    if (activeEl) observer.observe(activeEl);
    window.addEventListener("resize", updateIndicator);
    if (document.fonts?.ready) void document.fonts.ready.then(updateIndicator).catch(() => undefined);
    return () => {
      window.cancelAnimationFrame(frame);
      observer.disconnect();
      window.removeEventListener("resize", updateIndicator);
    };
  }, [activeKey, collapsed, isAdmin, projectId, updateIndicator]);

  const renderNavButton = (item: (typeof navItems)[number]) => {
    const Icon = item.icon;
    const disabled = item.needsProject && !item.target;
    return (
      <button
        key={item.key}
        ref={(element) => {
          itemRefs.current[item.key] = element;
        }}
        type="button"
        disabled={disabled}
        title={disabled ? "Chọn một dự án trước" : collapsed ? undefined : item.label}
        onClick={() => item.target && go(item.target)}
        data-testid={`nav-${item.key}`}
        aria-current={item.active ? "page" : undefined}
        className={cn(
          "sidebar-nav-btn group relative z-10 flex w-full items-center rounded-lg text-left text-[13px] font-medium outline-none transition-colors duration-[160ms] focus-visible:ring-2 focus-visible:ring-primary/40",
          collapsed ? "h-10 justify-center px-0" : "h-9 gap-2.5 px-3",
          item.active ? "text-primary" : "text-muted hover:bg-primary/5 hover:text-ink",
          disabled && "cursor-not-allowed opacity-45 hover:bg-transparent hover:text-muted",
        )}
      >
        <Icon className={cn("shrink-0", collapsed ? "h-[18px] w-[18px]" : "h-4 w-4")} aria-hidden />
        {!collapsed ? <span className="min-w-0 flex-1 truncate">{item.label}</span> : null}
        {!collapsed && item.badge > 0 ? (
          <span
            data-testid={`sidebar-badge-${item.key}`}
            className="shrink-0 rounded-full bg-slate-200/70 px-1.5 py-0.5 text-[11px] font-medium tabular-nums text-slate-600 dark:bg-slate-800 dark:text-slate-300"
          >
            {item.badge}
          </span>
        ) : null}
        {collapsed && item.badge > 0 ? (
          <span
            data-testid={`sidebar-badge-dot-${item.key}`}
            className="absolute right-1.5 top-1.5 h-1.5 w-1.5 rounded-full bg-primary/80"
            aria-label={`${item.badge} mục`}
          />
        ) : null}
        {collapsed ? (
          <span
            role="tooltip"
            data-testid={`sidebar-tooltip-${item.key}`}
            className="pointer-events-none absolute left-full top-1/2 z-[60] ml-2 -translate-y-1/2 whitespace-nowrap rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 opacity-0 shadow-lg transition-opacity duration-150 group-hover:opacity-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
          >
            {item.label}
            {item.badge > 0 ? ` · ${item.badge}` : ""}
          </span>
        ) : null}
      </button>
    );
  };

  const navGroups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items
      .map((groupItem) => navItems.find((item) => item.key === groupItem.key))
      .filter((item): item is (typeof navItems)[number] => Boolean(item)),
  }));

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className={cn("flex shrink-0", collapsed ? "flex-col items-center gap-2 px-2 pb-3 pt-4" : "items-center gap-2.5 px-4 pb-4 pt-4")}>
        <span className="sidebar-logo-tile flex h-9 w-9 shrink-0 items-center justify-center">
          <img src="/evat-logo.png" alt="EVAT" className="h-7 w-7 object-contain" />
        </span>
        {!collapsed ? (
          <div className="flex min-w-0 flex-1 items-center gap-2">
            <p className="text-[17px] font-bold leading-none tracking-tight text-ink">EVAT</p>
            <span
              className="rounded-full border border-subtle bg-canvas px-1.5 py-0.5 font-mono text-[9px] font-semibold leading-none text-muted"
              data-testid="sidebar-version"
            >
              v2.3.3
            </span>
          </div>
        ) : (
          <span data-testid="sidebar-version" className="sr-only">
            v2.3.3
          </span>
        )}
        {onToggleCollapse ? (
          <button
            type="button"
            onClick={onToggleCollapse}
            data-testid="sidebar-collapse-toggle"
            aria-label={collapsed ? "Mở rộng thanh điều hướng" : "Thu gọn thanh điều hướng"}
            title={collapsed ? "Mở rộng thanh điều hướng" : "Thu gọn thanh điều hướng"}
            className={cn(
              "flex shrink-0 items-center justify-center rounded-md text-muted transition-colors duration-[160ms] hover:bg-slate-200/70 hover:text-ink dark:hover:bg-slate-800",
              collapsed ? "h-7 w-7" : "h-7 w-7",
            )}
          >
            {collapsed ? <ChevronsRight className="h-4 w-4" aria-hidden /> : <ChevronsLeft className="h-4 w-4" aria-hidden />}
          </button>
        ) : null}
      </div>

      {!isAdmin ? (
        <div className={cn("shrink-0", collapsed ? "flex justify-center px-2 pb-3" : "px-3 pb-3")}>
          <label htmlFor="sidebar-project" className="sr-only">
            Chọn dự án
          </label>
          <div ref={projectRootRef} className={cn("relative", collapsed ? "w-10" : "w-full")}>
            <button
              type="button"
              id="sidebar-project"
              data-testid="sidebar-project-select"
              aria-haspopup="listbox"
              aria-expanded={projectOpen}
              onClick={() => setProjectOpen((value) => !value)}
              className={cn(
                "border border-slate-200/80 bg-white text-left outline-none transition-colors duration-[160ms] hover:border-primary/40 focus:border-primary dark:border-slate-800 dark:bg-slate-900",
                collapsed
                  ? "flex h-10 w-10 items-center justify-center rounded-lg shadow-2xs"
                  : "flex min-h-[46px] w-full items-center gap-2 rounded-lg px-2.5 py-1.5 shadow-2xs",
              )}
              title={project ? `${project.name} · ${project.code}` : "Chọn dự án"}
            >
              {collapsed ? (
                <span className="relative flex h-8 w-8 items-center justify-center rounded-md bg-primary/10 text-primary">
                  <FolderKanban className="h-4 w-4" aria-hidden />
                  <span
                    title={project ? project.status : undefined}
                    className={cn("absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full ring-2 ring-white dark:ring-slate-900", project ? STATUS_DOT[project.status] : "bg-muted/40")}
                  />
                </span>
              ) : (
                <>
                  <span
                    title={project ? project.status : undefined}
                    className={cn("h-2 w-2 shrink-0 rounded-full", project ? STATUS_DOT[project.status] : "bg-muted/40")}
                  />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-[12px] font-semibold leading-tight text-ink">{project ? project.name : "Chọn dự án…"}</span>
                    <span className="block truncate font-mono text-[10px] leading-tight text-muted">{project ? project.code : "Chưa chọn dự án"}</span>
                  </span>
                  <ChevronDown
                    className={cn("h-3.5 w-3.5 shrink-0 text-muted transition-transform duration-[160ms]", projectOpen && "rotate-180")}
                    aria-hidden
                  />
                </>
              )}
            </button>
            {projectOpen ? (
              <div
                role="listbox"
                aria-label="Danh sách dự án"
                data-testid="sidebar-project-popover"
                data-state={popoverState}
                className={cn(
                  "dropdown-panel absolute z-50 max-h-[280px] overflow-y-auto rounded-lg border border-slate-200 bg-surface p-1 shadow-xl dark:border-slate-800",
                  collapsed ? "left-full top-0 ml-2 w-64" : "left-0 right-0 top-full mt-1",
                )}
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
                      <span
                        title={item.status}
                        className={cn("h-1.5 w-1.5 shrink-0 rounded-full", STATUS_DOT[item.status] ?? "bg-muted/40")}
                      />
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

      <nav className={cn("min-h-0 flex-1 overflow-visible", collapsed ? "px-2" : "px-3")} aria-label="Điều hướng chính">
        {!isAdmin ? (
          <div ref={navRef} className="relative">
            {indicator && activeKey ? (
              <span
                aria-hidden
                data-testid="sidebar-nav-indicator"
                data-active-key={activeKey}
                className="sidebar-nav-indicator pointer-events-none absolute left-0 right-0 top-0 rounded-lg bg-primary/10"
                style={{ transform: `translateY(${indicator.top}px)`, height: `${indicator.height}px` }}
              >
                <span className="absolute left-0 top-1/2 h-4 w-[2.5px] -translate-y-1/2 rounded-full bg-blue-600" />
              </span>
            ) : null}
            <div className={cn(collapsed ? "space-y-1" : "space-y-3")}>
              {navGroups.map((group) => (
                <div key={group.label}>
                  {!collapsed ? (
                    <p
                      data-testid="sidebar-group-label"
                      className="px-3 pb-1 pt-1 text-[10px] font-medium uppercase tracking-wider text-slate-400 dark:text-slate-500"
                    >
                      {group.label}
                    </p>
                  ) : null}
                  <div className={cn(collapsed ? "space-y-1" : "space-y-0.5")}>{group.items.map((item) => renderNavButton(item))}</div>
                </div>
              ))}
            </div>
          </div>
        ) : null}
      </nav>

      <div className={cn("mt-auto shrink-0 border-t border-slate-200/80 dark:border-slate-800/80", collapsed ? "px-2 py-3" : "px-3 py-3")}>
        {isAdmin ? (
          <button
            type="button"
            onClick={() => go("/settings")}
            data-testid="nav-settings"
            title={collapsed ? "Cài đặt" : undefined}
            aria-current={route.segments[0] === "settings" ? "page" : undefined}
            className={cn(
              "sidebar-nav-btn group relative mb-1 flex w-full items-center rounded-lg text-left text-[13px] font-medium transition-colors duration-[160ms]",
              collapsed ? "h-10 justify-center px-0" : "gap-2.5 px-3 py-2",
              route.segments[0] === "settings" ? "bg-primary/10 text-primary" : "text-muted hover:bg-primary/5 hover:text-ink",
            )}
          >
            <SlidersHorizontal className={cn("shrink-0", collapsed ? "h-[18px] w-[18px]" : "h-4 w-4")} aria-hidden />
            {!collapsed ? <span>Cài đặt</span> : null}
            {collapsed ? (
              <span
                role="tooltip"
                className="pointer-events-none absolute left-full top-1/2 z-[60] ml-2 -translate-y-1/2 whitespace-nowrap rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 opacity-0 shadow-lg transition-opacity duration-150 group-hover:opacity-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
              >
                Cài đặt
              </span>
            ) : null}
          </button>
        ) : null}

        {isAdmin ? (
          <button
            type="button"
            onClick={() => go("/admin")}
            data-testid="nav-admin-bottom"
            title={collapsed ? "Quản trị nền tảng" : undefined}
            aria-current={route.segments[0] === "admin" ? "page" : undefined}
            className={cn(
              "sidebar-nav-btn group relative mb-1 flex w-full items-center rounded-lg text-left text-[13px] font-medium transition-colors duration-[160ms]",
              collapsed ? "h-10 justify-center px-0" : "gap-2.5 px-3 py-2",
              route.segments[0] === "admin" ? "bg-primary/10 text-primary" : "text-muted hover:bg-primary/5 hover:text-ink",
            )}
          >
            <Settings className={cn("shrink-0", collapsed ? "h-[18px] w-[18px]" : "h-4 w-4")} aria-hidden />
            {!collapsed ? <span>Quản trị nền tảng</span> : null}
            {collapsed ? (
              <span
                role="tooltip"
                className="pointer-events-none absolute left-full top-1/2 z-[60] ml-2 -translate-y-1/2 whitespace-nowrap rounded-md border border-slate-200 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 opacity-0 shadow-lg transition-opacity duration-150 group-hover:opacity-100 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
              >
                Quản trị nền tảng
              </span>
            ) : null}
          </button>
        ) : null}

        <div className={cn("flex", collapsed ? "flex-col items-center gap-2" : "items-center gap-2 rounded-lg px-2 py-1.5")}>
          {user ? (
            <>
              <span
                className="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-primary/15 text-[11px] font-bold text-primary"
                title={user.display_name || user.username}
              >
                {initials(user.username || user.display_name || "")}
              </span>
              {!collapsed ? (
                <div className="min-w-0 flex-1">
                  <p data-testid="sidebar-user-name" className="truncate text-[12px] font-semibold leading-tight text-ink">
                    {user.username}
                  </p>
                  <p data-testid="sidebar-user-role" className="truncate text-[10px] leading-tight text-muted">
                    {ROLE_LABELS[user.role]}
                  </p>
                </div>
              ) : null}
              <div className={cn("flex shrink-0 items-center gap-1", collapsed && "flex-col")}>
                <button
                  type="button"
                  onClick={toggleTheme}
                  data-testid="theme-toggle"
                  title={mode === "dark" ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối"}
                  aria-label={mode === "dark" ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối"}
                  className="flex h-7 w-7 items-center justify-center rounded-md text-muted transition-colors duration-[160ms] hover:bg-slate-200/70 hover:text-ink dark:hover:bg-slate-800"
                >
                  <span key={mode} className="theme-icon-rotate">
                    {mode === "dark" ? <Sun className="h-4 w-4" aria-hidden /> : <Moon className="h-4 w-4" aria-hidden />}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={handleLogout}
                  data-testid="logout-button"
                  title="Đăng xuất"
                  aria-label="Đăng xuất"
                  className="flex h-7 w-7 items-center justify-center rounded-md text-muted transition-colors duration-[160ms] hover:bg-danger/10 hover:text-danger"
                >
                  <LogOut className="h-4 w-4" aria-hidden />
                </button>
              </div>
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
