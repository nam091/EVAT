import { useCallback, useEffect, useState } from "react";
import { Activity, RefreshCw } from "lucide-react";

import { JsonBlock } from "../components/JsonBlock";
import { Badge, Card, CardBody, CardHeader, MoreMenu } from "../components/ui";
import { apiFetch, errorMessage } from "../lib/api";
import { useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";

interface HealthResponse {
  status: string;
  components: Record<string, Record<string, unknown>>;
}

export function AdminHealth() {
  const me = useAuthStore((state) => state.me);
  const isAdmin = me?.role === "PLATFORM_ADMIN";
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [config, setConfig] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async () => {
    if (!isAdmin) return;
    setLoading(true);
    try {
      const [healthRes, configRes] = await Promise.all([
        apiFetch<HealthResponse>("/admin/health"),
        apiFetch<Record<string, unknown>>("/admin/config"),
      ]);
      setHealth(healthRes);
      setConfig(configRes);
    } catch (err) {
      toast("error", "Không tải được sức khỏe hệ thống", errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [isAdmin]);

  useEffect(() => {
    void load();
  }, [load]);

  if (!isAdmin) {
    return (
      <Card className="p-6">
        <h1 className="text-card-title font-semibold">403 — Không có quyền truy cập</h1>
        <p className="mt-1 text-body text-muted">
          Trang sức khỏe hệ thống chỉ dành cho <span className="font-mono">PLATFORM_ADMIN</span>.
        </p>
      </Card>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-page-title font-bold">Sức khỏe hệ thống</h1>
          <p className="text-body text-muted">Hạ tầng, SSO, KMS, Audit sink, Draw.io offline và RLS — chỉ PLATFORM_ADMIN.</p>
        </div>
        <MoreMenu
          testId="admin-health-more-menu"
          panelTestId="admin-health-more-panel"
          items={[
            {
              key: "refresh",
              label: "Làm mới",
              icon: <RefreshCw size={14} strokeWidth={1.75} />,
              testId: "admin-health-refresh",
              loading: loading,
              onClick: () => void load(),
            },
          ]}
        />
      </div>

      <Card>
        <CardHeader
          title="Components"
          subtitle={health ? `Trạng thái tổng: ${health.status}` : "Đang tải…"}
          actions={
            health ? (
              <Badge tone={health.status === "ok" ? "pass" : "high"}>
                <Activity size={12} strokeWidth={1.75} /> {health.status}
              </Badge>
            ) : null
          }
        />
        <CardBody className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {health
            ? Object.entries(health.components).map(([name, info]) => {
                const status = String(info.status ?? "unknown");
                const tone = status === "ok" || status === "disabled_by_policy" || status === "configured" ? "pass" : status === "degraded" ? "medium" : "high";
                return (
                  <div key={name} className="rounded-card border border-subtle p-3">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[12px] font-semibold">{name}</span>
                      <Badge tone={tone}>{status}</Badge>
                    </div>
                    <p className="mt-1 break-words text-badge text-muted">
                      {Object.entries(info)
                        .filter(([key]) => key !== "status")
                        .map(([key, value]) => `${key}=${String(value)}`)
                        .join(" · ") || "—"}
                    </p>
                  </div>
                );
              })
            : null}
        </CardBody>
      </Card>

      {config ? (
        <Card>
          <CardHeader title="Cấu hình hệ thống" subtitle="Không chứa secret/KEK" />
          <CardBody>
            <JsonBlock value={config} />
          </CardBody>
        </Card>
      ) : null}
    </div>
  );
}
