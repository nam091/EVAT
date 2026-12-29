import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Eye, EyeOff, Lock, LogIn, Moon, ShieldCheck, Sun, User as UserIcon, Waypoints, Workflow } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { ROLE_LABELS, ROLE_SHORT } from "../lib/format";
import { navigate } from "../lib/router";
import type { DemoAccount } from "../lib/types";
import { useAuthStore } from "../stores/auth";
import { useThemeStore } from "../stores/theme";
import { Button, ErrorBanner, cn } from "../components/ui";

const FEATURES = [
  { icon: ShieldCheck, title: "VA-first, bằng chứng trước", text: "Mỗi phát hiện đi kèm bằng chứng và trạng thái xác minh; không kết luận an toàn khi chưa kiểm chứng." },
  { icon: Waypoints, title: "DFD & STRIDE hợp nhất", text: "Sơ đồ luồng dữ liệu sinh từ dữ liệu thật, ma trận STRIDE tự động bám theo tài sản và luồng cắt biên." },
  { icon: Workflow, title: "Mô phỏng đường tấn công", text: "Tính lại đường tấn công tới Crown Jewel ngay khi bạn ghi nhận kiểm soát giảm thiểu." },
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
    <div className="flex min-h-screen bg-canvas">
      <div className="relative hidden w-[46%] flex-col justify-between overflow-hidden bg-gradient-to-br from-[#0b1f3a] via-[#123a6b] to-[#1d4ed8] p-10 text-white lg:flex">
        <div className="pointer-events-none absolute -right-24 -top-24 h-80 w-80 rounded-full bg-sky-400/20 blur-3xl" />
        <div className="pointer-events-none absolute -bottom-32 -left-16 h-96 w-96 rounded-full bg-blue-300/15 blur-3xl" />
        <div className="relative">
          <div className="flex items-center gap-3">
            <span className="sidebar-logo-tile h-14 w-14">
              <img src="/evat-logo.png" alt="EVAT" className="h-12 w-12 object-contain" />
            </span>
            <div>
              <p className="text-3xl font-bold tracking-tight">EVAT</p>
              <p className="mt-0.5 text-xs text-blue-100/85">Evidence-based Vulnerability Assessment &amp; Threat modeling</p>
            </div>
          </div>
          <h1 className="mt-12 max-w-md text-[28px] font-semibold leading-snug">
            Đánh giá lỗ hổng dựa trên bằng chứng, kết nối thẳng tới mô hình mối đe dọa.
          </h1>
          <p className="mt-4 max-w-md text-sm leading-relaxed text-blue-100/85">
            Nạp dữ liệu quét lỗ hổng, Kubernetes, mạng và Active Directory vào một đồ thị thống nhất. Xác minh từng phát hiện, lượng hóa tồn dư và theo dõi đường tấn công tới tài sản trọng yếu.
          </p>
        </div>
        <div className="relative space-y-4">
          {FEATURES.map((feature) => {
            const Icon = feature.icon;
            return (
              <div key={feature.title} className="flex items-start gap-3">
                <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-white/10 ring-1 ring-white/20">
                  <Icon className="h-4 w-4" aria-hidden />
                </span>
                <div>
                  <p className="text-sm font-semibold">{feature.title}</p>
                  <p className="mt-0.5 max-w-sm text-xs leading-relaxed text-blue-100/75">{feature.text}</p>
                </div>
              </div>
            );
          })}
        </div>
        <p className="relative text-[11px] text-blue-100/60">Triển khai nội bộ, air-gapped · Dữ liệu ở lại trong hạ tầng của bạn</p>
      </div>

      <div className="relative flex flex-1 flex-col">
        <div className="flex items-center justify-between p-5 lg:justify-end">
          <div className="flex items-center gap-2 lg:hidden">
            <span className="sidebar-logo-tile h-9 w-9">
              <img src="/evat-logo.png" alt="EVAT" className="h-8 w-8 object-contain" />
            </span>
            <div>
              <p className="text-base font-bold leading-none text-ink">EVAT</p>
              <p className="mt-1 text-[10px] text-muted">Evidence-based VA &amp; Threat modeling</p>
            </div>
          </div>
          <button
            type="button"
            onClick={toggleTheme}
            className="inline-flex items-center gap-1.5 rounded-lg border border-subtle bg-surface px-2.5 py-1.5 text-xs font-medium text-muted transition-colors hover:border-primary/40 hover:text-ink"
            aria-label={mode === "dark" ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối"}
          >
            {mode === "dark" ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
            {mode === "dark" ? "Sáng" : "Tối"}
          </button>
        </div>

        <div className="flex flex-1 items-center justify-center px-5 pb-10">
          <div className="w-full max-w-[420px]">
            <div className="mb-6">
              <h2 className="text-[22px] font-semibold tracking-tight text-ink">Đăng nhập EVAT</h2>
              <p className="mt-1 text-sm text-muted">Sử dụng tài khoản nội bộ được cấp bởi quản trị nền tảng.</p>
            </div>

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
              <div className="mt-7">
                <div className="mb-2 flex items-center gap-2">
                  <div className="h-px flex-1 bg-subtle" />
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-muted">Tài khoản demo</span>
                  <div className="h-px flex-1 bg-subtle" />
                </div>
                <p className="mb-2 text-center text-[11px] text-muted">Bấm để điền tài khoản, sau đó chọn “Đăng nhập”.</p>
                <div className="grid grid-cols-2 gap-2">
                  {demoOrder.map((account) => (
                    <button
                      key={account.username}
                      type="button"
                      onClick={() => applyDemo(account)}
                      data-testid={`demo-account-${account.username}`}
                      className={cn(
                        "rounded-lg border px-3 py-2 text-left transition-colors",
                        selectedDemo === account.username
                          ? "border-primary bg-primary/5 ring-1 ring-primary/30"
                          : "border-subtle bg-surface hover:border-primary/40 hover:bg-primary/5",
                      )}
                    >
                      <p className="text-[12px] font-semibold text-ink">{account.display_name}</p>
                      <p className="mt-0.5 text-[10px] text-muted">
                        {ROLE_SHORT[account.role]} · {ROLE_LABELS[account.role]}
                      </p>
                      <p className="mt-1 font-mono text-[11px] text-primary">{account.username}</p>
                    </button>
                  ))}
                </div>
              </div>
            ) : null}

            <p className="mt-8 text-center text-[11px] text-muted">EVAT v2.0 · Flat Slate + Blue · Hoạt động hoàn toàn nội bộ</p>
          </div>
        </div>
      </div>
    </div>
  );
}
