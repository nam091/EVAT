import { useState } from "react";
import { KeyRound, ShieldCheck } from "lucide-react";

import { Button, Card } from "../components/ui";
import { useAuthStore } from "../stores/auth";
import { APP_VERSION } from "../lib/version";

export function LoginPage() {
  const login = useAuthStore((state) => state.login);
  const error = useAuthStore((state) => state.error);
  const [busy, setBusy] = useState(false);

  const handleLogin = async () => {
    setBusy(true);
    try {
      await login();
    } catch (err) {
      setBusy(false);
      throw err;
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas px-4 text-ink">
      <Card className="w-full max-w-md p-6">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-card bg-primary-soft/15 text-primary">
            <ShieldCheck size={24} strokeWidth={1.75} />
          </div>
          <div>
            <h1 className="text-card-title font-semibold">SAC Threat Modeling &amp; VA Platform</h1>
            <p className="text-body text-muted">{APP_VERSION} · Air-gapped · RBAC 4 vai trò</p>
          </div>
        </div>
        <p className="mt-4 text-body text-muted">
          Đăng nhập bằng tài khoản Keycloak của tổ chức (OIDC Authorization Code + PKCE S256). Phiên làm việc lưu trong
          sessionStorage của tab hiện tại.
        </p>
        {error ? (
          <p className="mt-3 rounded-md border border-danger bg-danger-tint px-3 py-2 text-body text-danger" role="alert">
            {error}
          </p>
        ) : null}
        <Button
          variant="primary"
          className="mt-5 w-full"
          loading={busy}
          icon={<KeyRound size={15} strokeWidth={1.75} />}
          onClick={handleLogin}
        >
          Đăng nhập bằng Keycloak
        </Button>
        <p className="mt-4 text-badge text-muted">
          Draw.io offline được nhúng same-origin, không có kết nối Internet. Mọi thao tác ghi đều qua backend SAC và
          PostgreSQL RLS.
        </p>
      </Card>
    </div>
  );
}
