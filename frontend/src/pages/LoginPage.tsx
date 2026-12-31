import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Eye, EyeOff, Lock, LogIn, Moon, Sun, User as UserIcon } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { navigate } from "../lib/router";
import type { DemoAccount } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useThemeStore } from "../stores/theme";
import { Button, ErrorBanner, cn } from "../components/ui";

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
    <div className="relative flex min-h-screen items-center justify-center bg-canvas px-4 py-10" data-testid="login-page">
      <button
        type="button"
        onClick={toggleTheme}
        className="absolute right-4 top-4 inline-flex h-[32px] w-[32px] items-center justify-center rounded-lg border border-subtle bg-surface text-muted transition-colors hover:border-primary/40 hover:text-ink"
        aria-label={mode === "dark" ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối"}
        title={mode === "dark" ? "Giao diện sáng" : "Giao diện tối"}
      >
        {mode === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
      </button>

      <div className="w-full max-w-[400px]">
        <div className="mb-5 flex flex-col items-center text-center">
          <span className="sidebar-logo-tile h-14 w-14">
            <img src="/evat-logo.png" alt="EVAT" className="h-12 w-12 object-contain" />
          </span>
          <h1 className="mt-3 text-[22px] font-semibold tracking-tight text-ink">Đăng nhập EVAT</h1>
          <p className="mt-1 text-xs text-muted">Hệ thống đánh giá lỗ hổng nội bộ</p>
        </div>

        <div className="rounded-card border border-subtle bg-surface p-6 shadow-[0_8px_28px_rgba(15,23,42,0.08)]" data-testid="login-card">
          <form onSubmit={onSubmit} className="space-y-4" noValidate>
            {error ? <ErrorBanner message={error} /> : null}
            <div>
              <label htmlFor="login-username" className="evat-label">
                Tên đăng nhập
              </label>
              <div className="relative">
                <UserIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
                <input
                  id="login-username"
                  name="username"
                  autoComplete="username"
                  className="evat-input pl-9"
                  placeholder="vd: lead"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoFocus
                />
              </div>
            </div>
            <div>
              <label htmlFor="login-password" className="evat-label">
                Mật khẩu
              </label>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
                <input
                  id="login-password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  className="evat-input pl-9 pr-10"
                  placeholder="Nhập mật khẩu"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? "Ẩn mật khẩu" : "Hiện mật khẩu"}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1 text-muted hover:text-ink"
                >
                  {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <Button type="submit" variant="primary" size="md" loading={submitting} icon={<LogIn className="h-4 w-4" />} className="w-full">
              {submitting ? "Đang đăng nhập…" : "Đăng nhập"}
            </Button>
          </form>

          {demoOrder.length > 0 ? (
            <div className="mt-5 border-t border-subtle pt-4">
              <p className="mb-2 text-center text-[10px] font-semibold uppercase tracking-wider text-muted">Tài khoản demo</p>
              <div className="grid grid-cols-4 gap-1.5">
                {demoOrder.map((account) => (
                  <button
                    key={account.username}
                    type="button"
                    onClick={() => applyDemo(account)}
                    data-testid={`demo-account-${account.username}`}
                    title={`${account.display_name} · ${account.role}`}
                    className={cn(
                      "h-8 truncate rounded-md border px-1.5 font-mono text-[11px] font-medium transition-colors",
                      selectedDemo === account.username
                        ? "border-primary bg-primary/10 text-primary ring-1 ring-primary/30"
                        : "border-subtle bg-canvas/40 text-muted hover:border-primary/40 hover:text-ink",
                    )}
                  >
                    {account.username}
                  </button>
                ))}
              </div>
            </div>
          ) : null}
        </div>

        <p className="mt-4 text-center text-[10px] text-muted">EVAT v2.3.3 · Air-gapped</p>
      </div>
    </div>
  );
}
