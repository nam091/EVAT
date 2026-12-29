import { useEffect, useMemo, useState } from "react";
import { ShieldCheck, ShieldAlert } from "lucide-react";

import { Badge, Button, Drawer } from "../../ui";
import { privilegeLabel } from "../../../lib/simulation/conditionLabels";
import type { Asset, Finding } from "../../../lib/types";
import type { WhatIfOverrides } from "../../../lib/simulation/types";
import type { SimulationController } from "../../../hooks/useSimulation";

export interface WhatIfDrawerProps {
  open: boolean;
  onClose: () => void;
  controller: SimulationController;
  assets: Asset[];
  findings: Finding[];
}

function targetLabel(step: { asset_key: string | null; flow_key: string | null }): string {
  return step.asset_key ?? step.flow_key ?? "mục tiêu";
}

export function WhatIfDrawer({ open, onClose, controller, assets, findings }: WhatIfDrawerProps) {
  const { baseResult, whatIfResult, whatIfOverrides, runWhatIf, busy } = controller;
  const [mfa, setMfa] = useState(false);
  const [pam, setPam] = useState(false);
  const [edr, setEdr] = useState(false);
  const [netpolIngress, setNetpolIngress] = useState(false);
  const [netpolEgress, setNetpolEgress] = useState(false);
  const [waf, setWaf] = useState(false);
  const [patchFindings, setPatchFindings] = useState(false);

  useEffect(() => {
    if (!open) return;
    const flags = whatIfOverrides.exposure_flags ?? {};
    const values = Object.values(flags);
    setMfa(values.some((item) => item.has_mfa === true));
    setPam(values.some((item) => item.has_pam_jit === true));
    setEdr(values.some((item) => item.endpoint_edr === true));
    setNetpolIngress(values.some((item) => item.has_network_policy_ingress === true));
    setNetpolEgress(values.some((item) => item.has_network_policy_egress === true));
    setWaf(whatIfOverrides.controls?.waf_blocking === true);
    setPatchFindings((whatIfOverrides.patched_finding_ids?.length ?? 0) > 0);
  }, [open, whatIfOverrides]);

  const buildOverrides = (): WhatIfOverrides => {
    const exposure_flags: Record<string, Record<string, boolean>> = {};
    const addFlag = (assetKey: string, key: string, value: boolean) => {
      exposure_flags[assetKey] = { ...(exposure_flags[assetKey] ?? {}), [key]: value };
    };
    if (mfa || pam || edr) {
      for (const asset of assets) {
        if (asset.selectors?.component_type !== "people_actor") continue;
        if (mfa) addFlag(asset.asset_key, "has_mfa", true);
        if (pam) addFlag(asset.asset_key, "has_pam_jit", true);
        if (edr) addFlag(asset.asset_key, "endpoint_edr", true);
      }
    }
    if (netpolIngress) {
      for (const asset of assets) addFlag(asset.asset_key, "has_network_policy_ingress", true);
    }
    if (netpolEgress) {
      for (const asset of assets) addFlag(asset.asset_key, "has_network_policy_egress", true);
    }
    const controls: Record<string, boolean> = {};
    if (waf) controls.waf_blocking = true;
    const patched_finding_ids = patchFindings
      ? findings
          .filter((finding) => !["CLOSED", "OBSOLETE", "SUPPRESSED_BY_VEX"].includes(finding.status) && ["Critical", "High"].includes(finding.severity))
          .map((finding) => finding.finding_id)
      : [];
    return {
      ...(Object.keys(exposure_flags).length > 0 ? { exposure_flags } : {}),
      ...(Object.keys(controls).length > 0 ? { controls } : {}),
      ...(patched_finding_ids.length > 0 ? { patched_finding_ids } : {}),
    };
  };

  const blockedStep = useMemo(() => whatIfResult?.steps.find((step) => step.status === "BLOCKED") ?? null, [whatIfResult]);
  const baseReached = baseResult?.summary.target_reached === true;
  const whatIfReached = whatIfResult?.summary.target_reached === true;
  const blockedNow = whatIfResult !== null && baseReached && !whatIfReached;
  const stillReached = whatIfResult !== null && whatIfReached;

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title="What-if — Thử nghiệm kiểm soát"
      width="lg"
      footer={
        <>
          <Button onClick={onClose}>Đóng</Button>
          <Button
            variant="primary"
            data-testid="what-if-run"
            loading={busy === "what-if"}
            icon={<ShieldCheck size={14} strokeWidth={1.75} />}
            onClick={() => void runWhatIf(buildOverrides())}
          >
            Chạy thử What-if
          </Button>
        </>
      }
    >
      <div className="space-y-4" data-testid="what-if-drawer">
        <div className="flex flex-wrap items-center gap-2">
          <span data-testid="what-if-experiment-label">
            <Badge tone="medium">Thử nghiệm — không thay đổi dữ liệu</Badge>
          </span>
          <span className="text-badge text-muted">Bật kiểm soát giả định trong RAM để so sánh đường tấn công.</span>
        </div>

        <section className="space-y-2 rounded-card border border-subtle bg-canvas p-3">
          <p className="text-badge font-semibold uppercase tracking-wide text-muted">Kiểm soát giả định</p>
          <label className="flex items-center gap-2 text-body">
            <input
              type="checkbox"
              checked={mfa}
              data-testid="what-if-mfa"
              onChange={(event) => setMfa(event.target.checked)}
              className="h-3.5 w-3.5 accent-[color:var(--primary)]"
            />
            <span>Bật MFA cho tất cả tài khoản (Con người &amp; Tài khoản)</span>
          </label>
          <label className="flex items-center gap-2 text-body">
            <input
              type="checkbox"
              checked={pam}
              data-testid="what-if-pam"
              onChange={(event) => setPam(event.target.checked)}
              className="h-3.5 w-3.5 accent-[color:var(--primary)]"
            />
            <span>Bật PAM/JIT cho tài khoản quản trị</span>
          </label>
          <label className="flex items-center gap-2 text-body">
            <input
              type="checkbox"
              checked={edr}
              data-testid="what-if-edr"
              onChange={(event) => setEdr(event.target.checked)}
              className="h-3.5 w-3.5 accent-[color:var(--primary)]"
            />
            <span>Bật EDR cho thiết bị người dùng</span>
          </label>
          <label className="flex items-center gap-2 text-body">
            <input
              type="checkbox"
              checked={netpolIngress}
              data-testid="what-if-netpol-ingress"
              onChange={(event) => setNetpolIngress(event.target.checked)}
              className="h-3.5 w-3.5 accent-[color:var(--primary)]"
            />
            <span>Bật NetworkPolicy Ingress cho toàn bộ asset</span>
          </label>
          <label className="flex items-center gap-2 text-body">
            <input
              type="checkbox"
              checked={netpolEgress}
              data-testid="what-if-netpol-egress"
              onChange={(event) => setNetpolEgress(event.target.checked)}
              className="h-3.5 w-3.5 accent-[color:var(--primary)]"
            />
            <span>Bật NetworkPolicy Egress cho toàn bộ asset</span>
          </label>
          <label className="flex items-center gap-2 text-body">
            <input
              type="checkbox"
              checked={waf}
              data-testid="what-if-waf"
              onChange={(event) => setWaf(event.target.checked)}
              className="h-3.5 w-3.5 accent-[color:var(--primary)]"
            />
            <span>Bật WAF chặn (kiểm soát bù trừ)</span>
          </label>
          <label className="flex items-center gap-2 text-body">
            <input
              type="checkbox"
              checked={patchFindings}
              data-testid="what-if-patch-findings"
              onChange={(event) => setPatchFindings(event.target.checked)}
              className="h-3.5 w-3.5 accent-[color:var(--primary)]"
            />
            <span>Vá CVE Critical/High đang mở (What-if)</span>
          </label>
        </section>

        {whatIfResult ? (
          <section className="space-y-3" data-testid="what-if-result">
            {blockedNow ? (
              <div className="flex items-start gap-2 rounded-card border border-emerald-200 bg-emerald-50 p-3" data-testid="what-if-blocked-badge">
                <ShieldCheck size={18} strokeWidth={1.75} className="mt-0.5 shrink-0 text-emerald-700" />
                <div>
                  <p className="text-body font-semibold text-emerald-700">
                    Đường tấn công đã bị chặn tại {blockedStep ? targetLabel(blockedStep) : "điểm kiểm soát"}
                  </p>
                  <p className="text-badge text-muted">So với kịch bản gốc đã tới đích. Thử nghiệm chỉ tồn tại trong RAM.</p>
                </div>
              </div>
            ) : stillReached ? (
              <div className="flex items-start gap-2 rounded-card border border-danger bg-danger-tint p-3" data-testid="what-if-still-reached">
                <ShieldAlert size={18} strokeWidth={1.75} className="mt-0.5 shrink-0 text-danger" />
                <div>
                  <p className="text-body font-semibold text-danger">Đường tấn công vẫn tới đích</p>
                  <p className="text-badge text-muted">Cần bổ sung kiểm soát tại các bước còn khai thác được.</p>
                </div>
              </div>
            ) : (
              <div className="rounded-card border border-subtle bg-canvas p-3 text-body text-muted" data-testid="what-if-neutral">
                Đã chạy thử What-if. Xem tóm tắt so sánh bên dưới.
              </div>
            )}

            <div className="overflow-hidden rounded-card border border-subtle">
              <table className="w-full border-collapse text-body">
                <thead className="bg-canvas text-left text-badge uppercase tracking-wide text-muted">
                  <tr>
                    <th className="px-2.5 py-1.5 font-semibold">Chỉ số</th>
                    <th className="px-2.5 py-1.5 font-semibold">Kịch bản gốc</th>
                    <th className="px-2.5 py-1.5 font-semibold">What-if</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-subtle">
                  <tr>
                    <td className="px-2.5 py-1.5 text-muted">Node khai thác</td>
                    <td className="px-2.5 py-1.5 tabular-nums">{baseResult?.summary.exploited_nodes ?? "—"}</td>
                    <td className="px-2.5 py-1.5 tabular-nums font-semibold">{whatIfResult.summary.exploited_nodes}</td>
                  </tr>
                  <tr>
                    <td className="px-2.5 py-1.5 text-muted">Node bị chặn</td>
                    <td className="px-2.5 py-1.5 tabular-nums">{baseResult?.summary.blocked_nodes ?? "—"}</td>
                    <td className="px-2.5 py-1.5 tabular-nums font-semibold">{whatIfResult.summary.blocked_nodes}</td>
                  </tr>
                  <tr>
                    <td className="px-2.5 py-1.5 text-muted">Node cần xác minh</td>
                    <td className="px-2.5 py-1.5 tabular-nums">{baseResult?.summary.conditional_nodes ?? "—"}</td>
                    <td className="px-2.5 py-1.5 tabular-nums font-semibold">{whatIfResult.summary.conditional_nodes}</td>
                  </tr>
                  <tr>
                    <td className="px-2.5 py-1.5 text-muted">Quyền cao nhất</td>
                    <td className="px-2.5 py-1.5">{baseResult ? privilegeLabel(baseResult.summary.peak_privilege) : "—"}</td>
                    <td className="px-2.5 py-1.5 font-semibold">{privilegeLabel(whatIfResult.summary.peak_privilege)}</td>
                  </tr>
                  <tr>
                    <td className="px-2.5 py-1.5 text-muted">Tới đích</td>
                    <td className="px-2.5 py-1.5">{baseResult ? (baseResult.summary.target_reached ? "Có" : "Không") : "—"}</td>
                    <td className="px-2.5 py-1.5 font-semibold">{whatIfResult.summary.target_reached ? "Có" : "Không"}</td>
                  </tr>
                  <tr>
                    <td className="px-2.5 py-1.5 text-muted">Đích trọng yếu bị chạm</td>
                    <td className="px-2.5 py-1.5">{baseResult?.summary.affected_crown_jewels.join(", ") || "—"}</td>
                    <td className="px-2.5 py-1.5 font-semibold">{whatIfResult.summary.affected_crown_jewels.join(", ") || "—"}</td>
                  </tr>
                </tbody>
              </table>
            </div>

            {whatIfResult.steps.some((step) => step.status === "BLOCKED") ? (
              <div className="space-y-1.5">
                <p className="text-badge font-semibold uppercase tracking-wide text-muted">Các bước bị chặn trong What-if</p>
                <ul className="space-y-1">
                  {whatIfResult.steps
                    .filter((step) => step.status === "BLOCKED")
                    .slice(0, 8)
                    .map((step) => (
                      <li key={step.step_no} className="flex items-start gap-2 rounded-md border border-emerald-200 bg-emerald-50 px-2 py-1.5 text-[11.5px]">
                        <span className="font-mono text-[10px] font-semibold text-muted">#{step.step_no}</span>
                        <span className="min-w-0 flex-1">
                          <strong className="font-medium text-ink">{targetLabel(step)}</strong>
                          <span className="text-muted"> · {step.log_message}</span>
                        </span>
                      </li>
                    ))}
                </ul>
              </div>
            ) : null}
          </section>
        ) : (
          <p className="text-body text-muted">Chọn kiểm soát giả định rồi bấm “Chạy thử What-if” để so sánh với kịch bản gốc.</p>
        )}
      </div>
    </Drawer>
  );
}
