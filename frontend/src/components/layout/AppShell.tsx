import { APP_VERSION } from "../../lib/version";
import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  Activity,
  BarChart3,
  ChevronDown,
  FileSignature,
  FolderKanban,
  Inbox,
  LogOut,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
  Workflow,
} from "lucide-react";

import { useFocusMode } from "../../contexts/FocusModeContext";
import { useIngestJobs } from "../../contexts/IngestJobContext";
import { useAnimatedPresence } from "../../hooks/useAnimatedPresence";
import { navigate, type Route } from "../../lib/router";
import { useAuthStore } from "../../stores/auth";
import { useProjectStore } from "../../stores/project";
import { useThemeStore, type ThemeMode } from "../../stores/theme";
import { useTriageStore } from "../../stores/triage";
import { useUiStore } from "../../stores/ui";
import { Select } from "../ui";

interface NavItem {
  key: string;
  label: string;
  icon: typeof FolderKanban;
  href?: string;
  projectScoped?: boolean;
  roles: string[];
  badgeKey?: "triage";
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

const READ_ROLES = ["VA_LEAD", "VA_ENGINEER", "DEV_INFRA"];

const NAV_GROUPS: NavGroup[] = [
  {
    label: "Tổng quan",
    items: [
      { key: "projects", label: "Dự án", icon: FolderKanban, href: "#/projects", roles: READ_ROLES },
      { key: "kpi", label: "Tổng quan KPI", icon: BarChart3, projectScoped: true, roles: READ_ROLES },
    ],
  },
  {
    label: "Đánh giá",
    items: [
      { key: "diagram", label: "Sơ đồ & Đầu vào", icon: Workflow, projectScoped: true, roles: READ_ROLES },
      { key: "triage", label: "Hàng đợi xử lý", icon: Inbox, projectScoped: true, roles: READ_ROLES, badgeKey: "triage" },
      { key: "findings", label: "Findings", icon: ShieldAlert, projectScoped: true, roles: READ_ROLES },
      { key: "verifications", label: "Xác minh bằng chứng", icon: ShieldCheck, projectScoped: true, roles: READ_ROLES },
    ],
  },
  {
    label: "Quản trị",
    items: [
      { key: "signoff", label: "Risk Acceptance", icon: FileSignature, projectScoped: true, roles: READ_ROLES },
      { key: "settings", label: "Cài đặt dự án", icon: Settings, projectScoped: true, roles: ["VA_LEAD", "VA_ENGINEER"] },
      { key: "audit", label: "Audit Log", icon: ScrollText, href: "#/audit", roles: ["VA_LEAD"] },
      { key: "admin", label: "Sức khỏe hệ thống", icon: Activity, href: "#/admin/health", roles: ["PLATFORM_ADMIN"] },
    ],
  },
];

const MODE_LABEL: Record<ThemeMode, string> = { light: "Sáng", dark: "Tối", system: "Hệ thống" };

function ModeIcon({ mode }: { mode: ThemeMode }) {
  if (mode === "light") return <Sun size={14} strokeWidth={1.75} />;
  if (mode === "dark") return <Moon size={14} strokeWidth={1.75} />;
  return <Monitor size={14} strokeWidth={1.75} />;
}

function isItemActive(item: NavItem, route: Route, currentProjectId: string | null): boolean {
  if (item.href) return route.path === item.href.replace(/^#/, "");
  if (!item.projectScoped || !currentProjectId) return false;
  const [first, second, third] = route.segments;
  if (first !== "projects" || second !== currentProjectId) return false;
  if (item.key === "triage") return ["triage", "questions", "unmapped", "ai"].includes(third ?? "");
  if (item.key === "settings") return ["settings", "members"].includes(third ?? "");
  return third === item.key;
}

export function AppShell({ route, children }: { route: Route; children: ReactNode }) {
  const me = useAuthStore((state) => state.me);
  const logout = useAuthStore((state) => state.logout);
  const projects = useProjectStore((state) => state.projects);
  const currentProjectId = useProjectStore((state) => state.currentProjectId);
  const selectProject = useProjectStore((state) => state.selectProject);
  const mode = useThemeStore((state) => state.mode);
  const setMode = useThemeStore((state) => state.setMode);
  const collapsed = useUiStore((state) => state.sidebarCollapsed);
  const toggleSidebar = useUiStore((state) => state.toggleSidebar);
  const syncSidebarForViewport = useUiStore((state) => state.syncSidebarForViewport);
  const ingestVersion = useIngestJobs().refreshVersion[currentProjectId ?? ""] ?? 0;
  const triageCounts = useTriageStore((state) => state.counts);
  const refreshTriage = useTriageStore((state) => state.refresh);
  const { focusMode } = useFocusMode();
  const [userMenuOpen, setUserMenuOpen] = useState(false);
  const userMenuRef = useRef<HTMLDivElement>(null);
  const userMenuPresence = useAnimatedPresence(userMenuOpen, { duration: 140, exitDuration: 140 });

  useEffect(() => {
    if (!userMenuOpen) return;
    const onPointerDown = (event: MouseEvent) => {
      if (userMenuRef.current && !userMenuRef.current.contains(event.target as Node)) setUserMenuOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setUserMenuOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [userMenuOpen]);

  useEffect(() => {
    const onResize = () => syncSidebarForViewport();
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [syncSidebarForViewport]);

  useEffect(() => {
    if (!me) return;
    const project = projects.find((item) => item.project_id === currentProjectId);
    void refreshTriage(currentProjectId, me.role, project?.ai_policy === "CLOUD_ZDR");
  }, [currentProjectId, me, projects, refreshTriage, ingestVersion]);

  if (!me) return null;
  const role = me.role;
  const isPlatformAdmin = role === "PLATFORM_ADMIN";
  const currentProject = projects.find((p) => p.project_id === currentProjectId) ?? null;
  const triageTotal = triageCounts.questions + triageCounts.unmapped + triageCounts.ai;

  const visibleGroups = NAV_GROUPS.map((group) => ({
    ...group,
    items: group.items.filter((item) => item.roles.includes(role)),
  })).filter((group) => group.items.length > 0);

  const handleProjectChange = (projectId: string) => {
    selectProject(projectId);
    const sub = route.segments[0] === "projects" && route.segments[2] ? route.segments[2] : "diagram";
    navigate(`/projects/${projectId}/${sub}`);
  };

  return (
    <div
      className={focusMode ? "h-screen w-screen overflow-hidden bg-canvas text-ink" : "flex min-h-screen bg-canvas text-ink"}
      data-focus-mode={focusMode ? "true" : undefined}
    >
      {!focusMode ? (
      <aside
        key="sidebar"
        data-testid="sidebar"
        data-collapsed={collapsed ? "true" : "false"}
        className={`flex shrink-0 flex-col border-r border-subtle bg-sidebar transition-[width] duration-200 ${
          collapsed ? "w-[60px]" : "w-[240px]"
        }`}
      >
        <div className={`flex items-center gap-2.5 border-b border-subtle py-4 ${collapsed ? "justify-center px-0" : "px-4"}`}>
          <svg
            className="sidebar-logo h-7 w-7 shrink-0"
            viewBox="0 0 24 24"
            fill="none"
            stroke="#0f172a"
            strokeWidth="1.75"
            strokeLinecap="round"
            strokeLinejoin="round"
            aria-hidden="true"
          >
            <path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3Z" />
            <path d="m8.5 12 2.4 2.4 4.6-4.8" />
          </svg>
          {!collapsed ? (
            <div className="min-w-0">
              <p className="truncate text-card-title font-semibold leading-tight">SAC TM &amp; VA</p>
              <p className="text-badge text-muted">{APP_VERSION} · Air-gapped</p>
            </div>
          ) : null}
        </div>

        <nav className="flex-1 overflow-y-auto py-2" aria-label="Điều hướng chính">
          {visibleGroups.map((group, groupIndex) => (
            <div key={group.label}>
              {collapsed ? (
                groupIndex > 0 ? <div className="mx-2 my-2 border-t border-subtle" /> : null
              ) : (
                <p className="px-4 pb-1 pt-3 text-badge font-semibold uppercase tracking-wide text-muted">{group.label}</p>
              )}
              <div className={collapsed ? "flex flex-col items-center gap-1" : "space-y-0.5 px-2"}>
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const href = item.projectScoped
                    ? currentProjectId
                      ? `#/projects/${currentProjectId}/${item.key}`
                      : null
                    : item.href ?? null;
                  const active = isItemActive(item, route, currentProjectId);
                  const badgeValue = item.badgeKey === "triage" ? triageTotal : 0;
                  const baseClass = collapsed
                    ? `group relative flex h-10 w-10 items-center justify-center rounded-md transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                        active ? "bg-primary-soft/15 text-primary" : "text-ink hover:bg-canvas"
                      }`
                    : `flex items-center gap-2 rounded-md px-2.5 py-2 text-body transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                        active ? "bg-primary-soft/15 font-semibold text-primary" : "text-ink hover:bg-canvas"
                      }`;
                  const tooltip = collapsed ? (
                    <span className="pointer-events-none absolute left-full top-1/2 z-50 ml-2 -translate-y-1/2">
                      <span
                        data-testid={`nav-tooltip-${item.key}`}
                        className="tooltip-pop block whitespace-nowrap rounded-md border border-subtle bg-surface px-2 py-1 text-badge font-medium text-ink shadow-md"
                      >
                        {item.label}
                      </span>
                    </span>
                  ) : null;

                  if (!href) {
                    return (
                      <span
                        key={item.key}
                        aria-label={item.label}
                        className={`${baseClass} cursor-not-allowed opacity-50`}
                        title={collapsed ? undefined : "Chọn dự án trước"}
                      >
                        <Icon size={16} strokeWidth={1.75} />
                        {!collapsed ? <span>{item.label}</span> : null}
                        {tooltip}
                      </span>
                    );
                  }
                  return (
                    <a
                      key={item.key}
                      href={href}
                      aria-label={item.label}
                      aria-current={active ? "page" : undefined}
                      className={baseClass}
                    >
                      <Icon size={16} strokeWidth={1.75} className="shrink-0" />
                      {!collapsed ? <span className="min-w-0 flex-1 truncate">{item.label}</span> : null}
                      {badgeValue > 0 ? (
                        collapsed ? (
                          <span
                            data-testid="nav-triage-badge"
                            className="absolute right-1 top-1 h-2 w-2 rounded-full bg-primary"
                            aria-label={`${badgeValue} mục chờ`}
                          />
                        ) : (
                          <span
                            data-testid="nav-triage-badge"
                            className="ml-auto rounded-md bg-primary-soft/15 px-1.5 text-badge font-semibold tabular-nums text-primary"
                          >
                            {badgeValue}
                          </span>
                        )
                      ) : null}
                      {tooltip}
                    </a>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className={`flex items-center border-t border-subtle py-2.5 ${collapsed ? "justify-center px-0" : "justify-between gap-2 px-4"}`}>
          {!collapsed ? (
            <p className="min-w-0 truncate font-mono text-badge text-muted" title={me.tenant_id}>
              {me.tenant_id}
            </p>
          ) : null}
          <button
            type="button"
            data-testid="sidebar-toggle"
            onClick={toggleSidebar}
            aria-label={collapsed ? "Mở rộng thanh bên" : "Thu gọn thanh bên"}
            title={collapsed ? "Mở rộng thanh bên" : "Thu gọn thanh bên"}
            className="group relative rounded-md p-1.5 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            {collapsed ? <PanelLeftOpen size={16} strokeWidth={1.75} /> : <PanelLeftClose size={16} strokeWidth={1.75} />}
            {collapsed ? (
              <span className="pointer-events-none absolute bottom-full left-1/2 z-50 mb-2 -translate-x-1/2">
                <span className="tooltip-pop block whitespace-nowrap rounded-md border border-subtle bg-surface px-2 py-1 text-badge font-medium text-ink shadow-md">
                  Mở rộng thanh bên
                </span>
              </span>
            ) : null}
          </button>
        </div>
      </aside>
      ) : null}

      <div key="content" className={focusMode ? "flex h-full w-full min-w-0 flex-col" : "flex min-w-0 flex-1 flex-col"}>
        {!focusMode ? (
        <header key="topbar" data-testid="global-topbar" className="flex flex-wrap items-center justify-between gap-3 border-b border-subtle bg-surface px-5 py-2.5">
          <div className="flex min-w-0 items-center gap-3">
            <ShieldCheck size={18} strokeWidth={1.75} className="text-primary" />
            {!isPlatformAdmin ? (
              <Select
                aria-label="Chọn dự án"
                value={currentProjectId ?? ""}
                onChange={(event) => handleProjectChange(event.target.value)}
                options={
                  projects.length > 0
                    ? projects.map((p) => ({ value: p.project_id, label: p.name }))
                    : [{ value: "", label: "Chưa có dự án" }]
                }
                title={currentProject ? `${currentProject.name} · ${currentProject.project_id}` : undefined}
                className="min-w-48 py-1"
              />
            ) : (
              <span className="text-card-title font-semibold">Quản trị hạ tầng</span>
            )}
          </div>

          <div className="relative" ref={userMenuRef}>
            <button
              type="button"
              data-testid="user-menu-button"
              aria-haspopup="menu"
              aria-expanded={userMenuOpen}
              onClick={() => setUserMenuOpen((value) => !value)}
              className="inline-flex items-center gap-1.5 rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-badge font-medium text-ink transition-colors hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              <span className="font-mono">{me.username}</span>
              <span className="text-muted">·</span>
              <span>{role}</span>
              <ChevronDown size={13} strokeWidth={1.75} className="text-muted" />
            </button>
            {userMenuOpen || userMenuPresence.mounted ? (
              <div
                role="menu"
                data-testid="user-menu-panel"
                data-state={userMenuPresence.visible ? "open" : "closed"}
                className="dropdown-panel absolute right-0 top-full z-50 mt-1 w-60 rounded-md border border-subtle bg-surface p-2 shadow-lg"
              >
                <p className="px-1.5 pb-1 text-badge font-semibold uppercase tracking-wide text-muted">Giao diện</p>
                <div className="grid grid-cols-3 gap-1" role="group" aria-label="Chế độ giao diện">
                  {(["light", "dark", "system"] as ThemeMode[]).map((m) => (
                    <button
                      key={m}
                      type="button"
                      data-testid={`theme-${m}`}
                      aria-pressed={mode === m}
                      onClick={() => setMode(m)}
                      title={MODE_LABEL[m]}
                      className={`flex items-center justify-center gap-1 rounded px-1.5 py-1.5 text-badge font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                        mode === m ? "bg-primary-soft/15 text-primary" : "text-muted hover:bg-canvas hover:text-ink"
                      }`}
                    >
                      <ModeIcon mode={m} />
                      <span>{MODE_LABEL[m]}</span>
                    </button>
                  ))}
                </div>
                <div className="my-2 border-t border-subtle" />
                <button
                  type="button"
                  role="menuitem"
                  data-testid="logout-button"
                  onClick={() => {
                    setUserMenuOpen(false);
                    logout();
                  }}
                  className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                >
                  <LogOut size={14} strokeWidth={1.75} /> Đăng xuất
                </button>
              </div>
            ) : null}
          </div>
        </header>
        ) : null}
        <main key="main" className={focusMode ? "h-full w-full overflow-hidden" : "min-w-0 flex-1 px-5 py-5"}>
          <div key={route.path} className={focusMode ? "h-full min-h-0" : "page-enter min-h-full"}>
            {children}
          </div>
        </main>
      </div>
    </div>
  );
}
