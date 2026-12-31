import { useEffect, useRef, useState, type ReactNode } from "react";
import { Menu, X } from "lucide-react";
import { useRoute } from "../../lib/router";
import { useAuthStore } from "../../stores/auth";
import { useProjectStore } from "../../stores/project";
import { Sidebar, SidebarContent } from "./Sidebar";

export function AppShell({ children, flush = false }: { children: ReactNode; flush?: boolean }) {
  const route = useRoute();
  const user = useAuthStore((s) => s.user);
  const loadProject = useProjectStore((s) => s.load);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [mobileClosing, setMobileClosing] = useState(false);
  const closeTimerRef = useRef<number | null>(null);

  const routeProjectId = route.segments[0] === "projects" && route.segments[1] ? route.segments[1] : null;

  useEffect(() => {
    if (user && user.role !== "PLATFORM_ADMIN" && routeProjectId) {
      void loadProject(routeProjectId);
    }
  }, [routeProjectId, user, loadProject]);

  useEffect(() => {
    if (closeTimerRef.current) window.clearTimeout(closeTimerRef.current);
    closeTimerRef.current = null;
    setMobileOpen(false);
    setMobileClosing(false);
  }, [route.path]);

  useEffect(() => {
    return () => {
      if (closeTimerRef.current) window.clearTimeout(closeTimerRef.current);
    };
  }, []);

  const openMobile = () => {
    if (closeTimerRef.current) window.clearTimeout(closeTimerRef.current);
    closeTimerRef.current = null;
    setMobileClosing(false);
    setMobileOpen(true);
  };

  const closeMobile = () => {
    if (!mobileOpen || mobileClosing) return;
    setMobileClosing(true);
    if (closeTimerRef.current) window.clearTimeout(closeTimerRef.current);
    closeTimerRef.current = window.setTimeout(() => {
      setMobileOpen(false);
      setMobileClosing(false);
      closeTimerRef.current = null;
    }, 220);
  };

  useEffect(() => {
    if (!mobileOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") closeMobile();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  });

  return (
    <div className="flex h-screen overflow-hidden bg-canvas" data-testid="app-shell">
      <Sidebar />

      {mobileOpen ? (
        <div className="fixed inset-0 z-50 lg:hidden">
          <div
            className="mobile-drawer-backdrop absolute inset-0 bg-slate-950/45"
            data-closing={mobileClosing ? "true" : "false"}
            onClick={closeMobile}
            aria-hidden
          />
          <aside
            className="mobile-drawer-panel relative h-full w-[min(280px,86vw)] overflow-y-auto border-r border-subtle bg-slate-50 shadow-2xl dark:bg-slate-950"
            data-closing={mobileClosing ? "true" : "false"}
            aria-label="Điều hướng chính"
          >
            <button
              type="button"
              onClick={closeMobile}
              aria-label="Đóng menu"
              className="absolute right-3 top-4 z-10 rounded-md p-1 text-muted transition-colors hover:bg-primary/5 hover:text-ink"
            >
              <X className="h-4 w-4" />
            </button>
            <SidebarContent
              onNavigate={() => {
                setMobileOpen(false);
                setMobileClosing(false);
              }}
            />
          </aside>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <div className="mobile-topbar flex items-center gap-2 border-b border-subtle bg-surface px-4 py-2.5 lg:hidden">
          <button
            type="button"
            onClick={openMobile}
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
            <div key={route.path} className="page-enter mx-auto w-full max-w-[1360px] px-6 py-5">{children}</div>
          </main>
        )}
      </div>
    </div>
  );
}
