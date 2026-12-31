import { useEffect, useMemo, useRef, useState, type FormEvent, type PointerEvent as ReactPointerEvent } from "react";
import { Eye, EyeOff, Lock, LogIn, Moon, ShieldCheck, Sun, User as UserIcon } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { navigate } from "../lib/router";
import type { DemoAccount } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useThemeStore } from "../stores/theme";
import { Button, ErrorBanner } from "../components/ui";

export function LoginPage() {
  const login = useAuthStore((s) => s.login);
  const mode = useThemeStore((s) => s.mode);
  const toggleTheme = useThemeStore((s) => s.toggle);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [accounts, setAccounts] = useState<DemoAccount[]>([]);
  const [selectedDemo, setSelectedDemo] = useState<string | null>(null);
  const cardRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let active = true;
    api.auth
      .demoAccounts()
      .then((res) => {
        if (active) setAccounts(res.accounts ?? []);
      })
      .catch(() => {
        // demo accounts are optional
      });
    return () => {
      active = false;
    };
  }, []);

  const demoOrder = useMemo(() => {
    const order = ["lead", "engineer", "dev", "admin"];
    return [...accounts].sort((a, b) => order.indexOf(a.username) - order.indexOf(b.username));
  }, [accounts]);

  const applyDemo = (account: DemoAccount) => {
    setUsername(account.username);
    setPassword(account.password);
    setSelectedDemo(account.username);
    setError(null);
  };

  const handleCardPointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    const card = cardRef.current;
    if (!card) return;
    const rect = card.getBoundingClientRect();
    card.style.setProperty("--login-mx", `${event.clientX - rect.left}px`);
    card.style.setProperty("--login-my", `${event.clientY - rect.top}px`);
  };

  const handleCardPointerLeave = () => {
    const card = cardRef.current;
    if (!card) return;
    card.style.removeProperty("--login-mx");
    card.style.removeProperty("--login-my");
  };

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (!username.trim() || !password) {
      setError("Vui lòng nhập tên đăng nhập và mật khẩu.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const user = await login(username.trim(), password);
      navigate(user.role === "PLATFORM_ADMIN" ? "/admin" : "/projects");
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-stage" data-testid="login-page">
      <div className="login-backdrop" aria-hidden="true">
        <span className="login-aurora login-aurora-a" />
        <span className="login-aurora login-aurora-b" />
        <span className="login-aurora login-aurora-c" />
        <div className="login-grid" />
        <svg className="login-mesh" viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice" focusable="false">
          <g className="login-radar">
            <circle cx="720" cy="450" r="210" />
            <circle cx="720" cy="450" r="320" className="login-ring-dashed" />
            <circle cx="720" cy="450" r="430" className="login-ring-faint" />
            <circle cx="720" cy="450" r="540" className="login-ring-dashed login-ring-slow" />
          </g>
          <g className="login-links">
            <path d="M110 150 L260 260 L430 120 L590 230" />
            <path d="M110 150 L190 450 L140 730 L300 640 L470 790" />
            <path d="M1260 160 L1100 250 L960 120 L820 230" />
            <path d="M1260 160 L1330 330 L1230 480 L1290 760 L1110 680 L940 810" />
            <path d="M590 230 L820 230" />
            <path d="M190 450 L300 640" />
            <path d="M1230 480 L1110 680" />
            <path d="M430 120 L590 230" />
          </g>
          <g className="login-links-flow">
            <path d="M110 150 L260 260 L430 120 L590 230" />
            <path d="M1260 160 L1100 250 L960 120 L820 230" />
            <path d="M140 730 L300 640 L470 790" />
            <path d="M1290 760 L1110 680 L940 810" />
            <path d="M190 450 L110 150" />
            <path d="M1230 480 L1330 330" />
          </g>
          <g className="login-nodes">
            <circle cx="110" cy="150" r="13" className="login-node-halo" />
            <circle cx="110" cy="150" r="3.2" className="login-node-dot" />
            <circle cx="260" cy="260" r="2.6" className="login-node-dot" />
            <circle cx="430" cy="120" r="2.6" className="login-node-dot" />
            <circle cx="590" cy="230" r="3" className="login-node-dot" />
            <circle cx="1260" cy="160" r="13" className="login-node-halo" />
            <circle cx="1260" cy="160" r="3.2" className="login-node-dot" />
            <circle cx="1100" cy="250" r="2.6" className="login-node-dot" />
            <circle cx="960" cy="120" r="2.6" className="login-node-dot" />
            <circle cx="820" cy="230" r="3" className="login-node-dot" />
            <circle cx="140" cy="730" r="13" className="login-node-halo" />
            <circle cx="140" cy="730" r="3.2" className="login-node-dot" />
            <circle cx="300" cy="640" r="2.6" className="login-node-dot" />
            <circle cx="470" cy="790" r="3" className="login-node-dot" />
            <circle cx="1290" cy="760" r="13" className="login-node-halo" />
            <circle cx="1290" cy="760" r="3.2" className="login-node-dot" />
            <circle cx="1110" cy="680" r="2.6" className="login-node-dot" />
            <circle cx="940" cy="810" r="3" className="login-node-dot" />
            <circle cx="190" cy="450" r="3" className="login-node-dot" />
            <circle cx="1230" cy="480" r="3" className="login-node-dot" />
            <circle cx="1330" cy="330" r="2.6" className="login-node-dot" />
          </g>
        </svg>
        <span className="login-scanline" />
        <span className="login-vignette" />
      </div>

      <button
        type="button"
        onClick={toggleTheme}
        className="login-theme-toggle"
        aria-label={mode === "dark" ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối"}
        title={mode === "dark" ? "Giao diện sáng" : "Giao diện tối"}
      >
        <span key={mode} className="theme-icon-rotate inline-flex">
          {mode === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </span>
      </button>

      <main className="login-shell">
        <div className="login-brand">
          <div className="login-logo-wrap">
            <span className="login-logo-orbit" aria-hidden="true" />
            <span className="login-logo-pulse" aria-hidden="true" />
            <span className="sidebar-logo-tile login-logo-tile">
              <img src="/evat-logo.png" alt="EVAT" className="h-12 w-12 object-contain" />
            </span>
          </div>
          <h1 className="login-title">
            Đăng nhập <span className="login-title-accent">EVAT</span>
          </h1>
          <p className="login-subtitle">
            <span className="login-status-dot" aria-hidden="true" />
            Hệ thống đánh giá lỗ hổng nội bộ
          </p>
        </div>

        <div
          ref={cardRef}
          className="login-card"
          data-testid="login-card"
          onPointerMove={handleCardPointerMove}
          onPointerLeave={handleCardPointerLeave}
        >
          <span className="login-card-sheen" aria-hidden="true" />
          <form onSubmit={onSubmit} className="space-y-4" noValidate>
            {error ? <ErrorBanner message={error} /> : null}
            <div className="login-field">
              <label htmlFor="login-username" className="evat-label">
                Tên đăng nhập
              </label>
              <div className="relative">
                <UserIcon className="login-field-icon pointer-events-none h-4 w-4" aria-hidden />
                <input
                  id="login-username"
                  name="username"
                  autoComplete="username"
                  className="evat-input login-input pl-9"
                  placeholder="vd: lead"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoFocus
                />
              </div>
            </div>
            <div className="login-field">
              <label htmlFor="login-password" className="evat-label">
                Mật khẩu
              </label>
              <div className="relative">
                <Lock className="login-field-icon pointer-events-none h-4 w-4" aria-hidden />
                <input
                  id="login-password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  className="evat-input login-input pl-9 pr-10"
                  placeholder="Nhập mật khẩu"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? "Ẩn mật khẩu" : "Hiện mật khẩu"}
                  className="login-eye absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1 text-muted hover:text-ink"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <Button
              type="submit"
              variant="primary"
              size="md"
              loading={submitting}
              icon={<LogIn className="h-4 w-4" />}
              className="login-submit w-full"
            >
              {submitting ? "Đang đăng nhập…" : "Đăng nhập"}
            </Button>
          </form>

          {demoOrder.length > 0 ? (
            <div className="login-demo">
              <p className="login-demo-label">Tài khoản demo</p>
              <div className="grid grid-cols-4 gap-1.5">
                {demoOrder.map((account) => (
                  <button
                    key={account.username}
                    type="button"
                    onClick={() => applyDemo(account)}
                    data-testid={`demo-account-${account.username}`}
                    data-selected={selectedDemo === account.username ? "true" : "false"}
                    title={`${account.display_name} · ${account.role}`}
                    className="login-demo-chip truncate"
                  >
                    <span className="login-demo-dot" aria-hidden="true" />
                    {account.username}
                  </button>
                ))}
              </div>
            </div>
          ) : null}
        </div>

        <p className="login-foot">
          <ShieldCheck className="h-3 w-3" aria-hidden="true" />
          EVAT v2.3.3 · Air-gapped
        </p>
      </main>
    </div>
  );
}
