import { useEffect, useState } from "react";
import { ShieldAlert } from "lucide-react";

import { RiskListTab } from "./simulation/RiskListTab";
import { Badge, Button, Drawer, Select, Tabs } from "../ui";
import { apiFetch, errorMessage } from "../../lib/api";
import {
  AUTH_MODES,
  DATA_CLASSES,
  OP_TYPES,
  VERIFY_FIELDS,
  VERIFY_LABELS,
  protocolFromFlowKey,
  verificationSummary,
} from "../../lib/diagram";
import type { DiagramRisk, Flow } from "../../lib/types";
import { toast } from "../../stores/toast";

const VERIFY_OPTIONS = [
  { value: "UNKNOWN", label: "Chưa xác minh" },
  { value: "VERIFIED_TRUE", label: "Đạt" },
  { value: "VERIFIED_FALSE", label: "Không đạt" },
];

const AUTH_LABELS: Record<string, string> = {
  JWT: "JWT",
  MTLS: "mTLS",
  API_KEY: "API Key",
  OAUTH2: "OAuth2",
  PUBLIC_AUTH_ENDPOINT: "Public auth endpoint",
  WEBHOOK_SIGNATURE: "Webhook signature",
  NONE: "Không xác thực",
};

const OP_LABELS: Record<string, string> = {
  MONEY_MUTATION: "Thay đổi tiền",
  PRIVILEGE_CHANGE: "Thay đổi quyền",
  WRITE: "Ghi",
  READ_ONLY: "Chỉ đọc",
};

const DATA_CLASS_LABELS: Record<string, string> = {
  PII: "PII",
  FINANCIAL_TX: "Giao dịch tài chính",
  AUTH_TOKEN: "Token xác thực",
  PUBLIC: "Công khai",
  INTERNAL: "Nội bộ",
};

export interface FlowDrawerProps {
  flow: Flow | null;
  open: boolean;
  onClose: () => void;
  projectId: string;
  canWrite: boolean;
  onSaved: () => Promise<void> | void;
  risks?: DiagramRisk[];
  aiPolicy?: string | null;
  role?: string;
  onRisksChanged?: () => Promise<void> | void;
}

export function FlowDrawer({ flow, open, onClose, projectId, canWrite, onSaved, risks = [], aiPolicy = null, role, onRisksChanged }: FlowDrawerProps) {
  const [tab, setTab] = useState("info");
  const [authMode, setAuthMode] = useState("JWT");
  const [opType, setOpType] = useState("WRITE");
  const [dataClass, setDataClass] = useState<string[]>([]);
  const [crossesTrustBoundary, setCrossesTrustBoundary] = useState(false);
  const [hasObjectIdParam, setHasObjectIdParam] = useState(false);
  const [verification, setVerification] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!flow) return;
    setTab("info");
    setAuthMode(flow.auth_mode);
    setOpType(flow.op_type);
    setDataClass([...flow.data_class]);
    setCrossesTrustBoundary(flow.crosses_trust_boundary);
    setHasObjectIdParam(flow.has_object_id_param);
    setVerification({
      idempotency_implemented: flow.idempotency_implemented,
      object_level_authz_verified: flow.object_level_authz_verified,
      sensitive_logging_masked: flow.sensitive_logging_masked,
      rate_limit_and_lockout_verified: flow.rate_limit_and_lockout_verified,
      webhook_hmac_and_replay_verified: flow.webhook_hmac_and_replay_verified,
    });
  }, [flow]);

  if (!flow) return null;

  const protocol = protocolFromFlowKey(flow.flow_key);
  const summary = verificationSummary(flow);
  const targetRiskCount = risks.filter(
    (risk) => risk.target_type === "FLOW" && risk.flow_id === flow.flow_id && risk.review_status !== "DISMISSED",
  ).length;

  const handleSave = async () => {
    setBusy(true);
    try {
      await apiFetch<Flow>(`/projects/${projectId}/flows/${flow.flow_id}`, {
        method: "PATCH",
        body: JSON.stringify({
          crosses_trust_boundary: crossesTrustBoundary,
          data_class: dataClass,
          auth_mode: authMode,
          op_type: opType,
          has_object_id_param: hasObjectIdParam,
          idempotency_implemented: verification.idempotency_implemented ?? "UNKNOWN",
          object_level_authz_verified: verification.object_level_authz_verified ?? "UNKNOWN",
          sensitive_logging_masked: verification.sensitive_logging_masked ?? "UNKNOWN",
          rate_limit_and_lockout_verified: verification.rate_limit_and_lockout_verified ?? "UNKNOWN",
          webhook_hmac_and_replay_verified: verification.webhook_hmac_and_replay_verified ?? "UNKNOWN",
        }),
      });
      toast("success", "Đã cập nhật flow", flow.flow_key);
      await onSaved();
      onClose();
    } catch (err) {
      toast("error", "Không cập nhật được flow", errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={`Flow · ${flow.flow_key}`}
      width="lg"
      footer={
        tab === "risks" ? (
          <Button onClick={onClose}>Đóng</Button>
        ) : (
          <>
            <Button onClick={onClose}>Hủy</Button>
            {canWrite ? (
              <Button variant="primary" data-testid="flow-save" loading={busy} onClick={() => void handleSave()}>
                Lưu thay đổi
              </Button>
            ) : null}
          </>
        )
      }
    >
      <div className="min-w-0 space-y-4 overflow-x-hidden" data-testid="flow-drawer">
        <Tabs
          items={[
            { value: "info", label: "Thông tin", testId: "flow-tab-info" },
            { value: "risks", label: "Rủi ro & Điều kiện", badge: targetRiskCount, testId: "flow-tab-risks" },
          ]}
          value={tab}
          onChange={setTab}
        />
        {tab === "risks" ? (
          <RiskListTab
            projectId={projectId}
            targetType="FLOW"
            flowId={flow.flow_id}
            risks={risks}
            canWrite={canWrite}
            aiPolicy={aiPolicy}
            role={role}
            onChanged={onRisksChanged ?? onSaved}
          />
        ) : (
        <div className="space-y-4">
        <div data-testid="flow-drawer-header" className="space-y-2">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="min-w-0 flex-1 truncate font-mono text-[12px] font-medium" title={flow.flow_key}>
              {flow.source_asset_key} → {flow.target_asset_key}
            </span>
            <span className="font-mono text-[10.5px] font-medium text-primary">{protocol}</span>
            {flow.crosses_trust_boundary ? (
              <Badge tone="neutral" className="gap-1">
                <ShieldAlert size={12} strokeWidth={1.75} /> Cross-TB
              </Badge>
            ) : null}
          </div>
          <p className="break-all font-mono text-[11px] text-muted">{flow.flow_key}</p>
          <div className="flex flex-wrap gap-2 text-badge">
            {summary.failed > 0 ? <span className="font-semibold text-danger">{summary.failed} chưa đạt</span> : null}
            {summary.unknown > 0 ? <span className="text-muted">{summary.unknown} chờ xác minh</span> : null}
            {summary.verified > 0 ? <span className="font-medium text-pass">{summary.verified} đã xác minh</span> : null}
          </div>
        </div>

        <section className="grid gap-3 sm:grid-cols-2">
          <Select
            label="Phương thức xác thực"
            value={authMode}
            disabled={!canWrite}
            data-testid="flow-auth-select"
            onChange={(event) => setAuthMode(event.target.value)}
            options={AUTH_MODES.map((mode) => ({ value: mode, label: AUTH_LABELS[mode] ?? mode }))}
          />
          <Select
            label="Loại thao tác"
            value={opType}
            disabled={!canWrite}
            data-testid="flow-op-select"
            onChange={(event) => setOpType(event.target.value)}
            options={OP_TYPES.map((op) => ({ value: op, label: OP_LABELS[op] ?? op }))}
          />
        </section>

        <fieldset className="text-body">
          <legend className="text-badge font-semibold uppercase tracking-wide text-muted">Phân loại dữ liệu</legend>
          <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1.5">
            {DATA_CLASSES.map((dc) => (
              <label key={dc} className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={dataClass.includes(dc)}
                  disabled={!canWrite}
                  data-testid={`flow-data-class-${dc}`}
                  onChange={(event) =>
                    setDataClass((prev) => (event.target.checked ? [...prev, dc] : prev.filter((item) => item !== dc)))
                  }
                  className="h-3.5 w-3.5 accent-[color:var(--primary)]"
                />
                <span className="text-[12px]">{DATA_CLASS_LABELS[dc] ?? dc}</span>
              </label>
            ))}
          </div>
        </fieldset>

        <div className="flex flex-wrap gap-4 text-body">
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={crossesTrustBoundary}
              disabled={!canWrite}
              data-testid="flow-cross-tb"
              onChange={(event) => setCrossesTrustBoundary(event.target.checked)}
              className="h-3.5 w-3.5 accent-[color:var(--primary)]"
            />
            Cắt ranh giới tin cậy
          </label>
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={hasObjectIdParam}
              disabled={!canWrite}
              data-testid="flow-object-id"
              onChange={(event) => setHasObjectIdParam(event.target.checked)}
              className="h-3.5 w-3.5 accent-[color:var(--primary)]"
            />
            Có tham số object ID
          </label>
        </div>

        <section className="space-y-2">
          <h3 className="text-card-title font-semibold">Xác minh kiểm soát</h3>
          <div className="grid gap-2 sm:grid-cols-2">
            {VERIFY_FIELDS.map((field) => (
              <Select
                key={field}
                label={VERIFY_LABELS[field] ?? field}
                value={verification[field] ?? "UNKNOWN"}
                disabled={!canWrite}
                data-testid={`flow-verify-${field}`}
                onChange={(event) => setVerification((prev) => ({ ...prev, [field]: event.target.value }))}
                options={VERIFY_OPTIONS}
              />
            ))}
          </div>
        </section>
        </div>
        )}
      </div>
    </Drawer>
  );
}
