import { useEffect, useState, type ReactNode } from "react";
import { Menu, X } from "lucide-react";
import { useRoute } from "../../lib/router";
import { useAuthStore } from "../../stores/auth";
import { useProjectStore } from "../../stores/project";
import { SidebarContent } from "./Sidebar";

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
              className="absolute right-3 top-4 z-10 rounded-md p-1 text-muted hover:bg-primary/5 hover:text-ink"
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
            <div className="page-enter mx-auto w-full max-w-[1360px] px-6 py-5">{children}</div>
          </main>
        )}
      </div>
    </div>
  );
}
