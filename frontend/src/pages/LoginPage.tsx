import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Eye, EyeOff, Lock, LogIn, Moon, ShieldCheck, Sun, User as UserIcon } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { navigate } from "../lib/router";
import type { DemoAccount } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useThemeStore } from "../stores/theme";
import { Button, ErrorBanner } from "../components/ui";

const TOPO_LINES = [
  "M96 120 V780",
  "M96 160 H210 V260 H310",
  "M96 330 H180 V420",
  "M96 500 H240 V590 H340",
  "M96 680 H190 V740",
  "M210 260 V420 H180",
  "M310 260 H390 V200",
  "M240 590 H390 V650",
  "M1344 120 V780",
  "M1344 160 H1230 V260 H1130",
  "M1344 330 H1260 V420",
  "M1344 500 H1200 V590 H1100",
  "M1344 680 H1250 V740",
  "M1230 260 V420 H1260",
  "M1130 260 H1050 V200",
  "M1200 590 H1050 V650",
  "M390 200 H520 V150",
  "M1050 200 H920 V150",
  "M390 650 H520 V720",
  "M1050 650 H920 V720",
];

const TOPO_NODES = [
  { cx: 96, cy: 120, r: 3 },
  { cx: 96, cy: 330, r: 3 },
  { cx: 96, cy: 500, r: 3 },
  { cx: 96, cy: 680, r: 3 },
  { cx: 310, cy: 260, r: 3.5, accent: true },
  { cx: 390, cy: 200, r: 3 },
  { cx: 340, cy: 590, r: 3.5, accent: true },
  { cx: 390, cy: 650, r: 3 },
  { cx: 520, cy: 150, r: 3 },
  { cx: 520, cy: 720, r: 3 },
  { cx: 1344, cy: 120, r: 3 },
  { cx: 1344, cy: 330, r: 3 },
  { cx: 1344, cy: 500, r: 3 },
  { cx: 1344, cy: 680, r: 3 },
  { cx: 1130, cy: 260, r: 3.5, accent: true },
  { cx: 1050, cy: 200, r: 3 },
  { cx: 1100, cy: 590, r: 3.5, accent: true },
  { cx: 1050, cy: 650, r: 3 },
  { cx: 920, cy: 150, r: 3 },
  { cx: 920, cy: 720, r: 3 },
];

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
        <div className="login-grid" />
        <svg className="login-topology" viewBox="0 0 1440 900" preserveAspectRatio="xMidYMid slice" focusable="false">
          <g className="login-topo-zones">
            <rect x="180" y="242" width="200" height="112" rx="4" />
            <rect x="1060" y="566" width="200" height="112" rx="4" />
          </g>
          <g className="login-topo-lines">
            {TOPO_LINES.map((d, index) => (
              <path key={d} d={d} pathLength={1} style={{ animationDelay: `${index * 38}ms` }} />
            ))}
          </g>
          <g className="login-topo-nodes">
            {TOPO_NODES.map((node, index) => (
              <circle
                key={`${node.cx}-${node.cy}`}
                cx={node.cx}
                cy={node.cy}
                r={node.r}
                className={node.accent ? "is-accent" : undefined}
                style={{ animationDelay: `${560 + index * 24}ms` }}
              />
            ))}
          </g>
        </svg>
      </div>

      <header className="login-topbar">
        <div className="login-topbar-brand">
          <img src="/evat-logo.png" alt="" className="h-6 w-6 object-contain" aria-hidden="true" />
          <span>EVAT</span>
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
      </header>

      <main className="login-shell">
        <div className="login-brand">
          <div className="login-logo-wrap">
            <span className="login-logo-ripple" aria-hidden="true" />
            <span className="sidebar-logo-tile login-logo-tile login-logo-reveal">
              <img src="/evat-logo.png" alt="EVAT" className="h-10 w-10 object-contain" />
            </span>
          </div>
          <h1 className="login-title login-reveal login-seq-2">Đăng nhập EVAT</h1>
          <p className="login-subtitle login-reveal login-seq-3">Hệ thống đánh giá lỗ hổng nội bộ</p>
        </div>

        <div className="login-card" data-testid="login-card">
          <span className="login-card-accent" aria-hidden="true" />
          <form onSubmit={onSubmit} className="login-form" noValidate>
            {error ? <ErrorBanner message={error} /> : null}
            <div className="login-field login-reveal login-seq-4">
              <label htmlFor="login-username" className="evat-label">
                Tên đăng nhập
              </label>
              <div className="relative">
                <UserIcon className="login-field-icon pointer-events-none h-4 w-4" aria-hidden />
                <input
                  id="login-username"
                  name="username"
                  autoComplete="username"
                  className="evat-input login-input"
                  placeholder="vd: lead"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoFocus
                />
              </div>
            </div>
            <div className="login-field login-reveal login-seq-5">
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
                  className="evat-input login-input login-input-password"
                  placeholder="Nhập mật khẩu"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? "Ẩn mật khẩu" : "Hiện mật khẩu"}
                  className="login-eye"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div className="login-reveal login-seq-6">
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
            </div>
          </form>

          {demoOrder.length > 0 ? (
            <div className="login-demo login-reveal login-seq-7">
              <p className="login-demo-label">Tài khoản demo</p>
              <div className="login-demo-grid">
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
                    {account.username}
                  </button>
                ))}
              </div>
            </div>
          ) : null}
        </div>

        <p className="login-foot login-reveal login-seq-8">
          <ShieldCheck className="h-3 w-3" aria-hidden="true" />
          EVAT v2.3.3 · Air-gapped
        </p>
      </main>
    </div>
  );
}
