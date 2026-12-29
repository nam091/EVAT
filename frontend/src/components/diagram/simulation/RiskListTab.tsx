import { useEffect, useMemo, useState } from "react";
import { MoreHorizontal, Plus, Sparkles, Trash2 } from "lucide-react";

import { ConditionBuilder } from "./ConditionBuilder";
import { Badge, Button, Select } from "../../ui";
import { apiFetch, errorMessage } from "../../../lib/api";
import {
  CONFIDENCE_LABELS,
  PRIVILEGE_TIERS,
  REVIEW_STATUS_LABELS,
  conditionSummary,
  defaultConditionForTarget,
  privilegeLabel,
  severityTone,
} from "../../../lib/diagram";
import type { AiEnrichResponse, DiagramRisk, RiskConditionTree } from "../../../lib/types";
import { toast } from "../../../stores/toast";

const SEVERITIES = ["Critical", "High", "Medium", "Low"];
const MENU_ITEM_CLASS =
  "flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary";

export interface RiskListTabProps {
  projectId: string;
  targetType: "NODE" | "FLOW";
  assetId?: string;
  flowId?: string;
  risks: DiagramRisk[];
  canWrite: boolean;
  aiPolicy?: string | null;
  role?: string;
  onChanged: () => Promise<void> | void;
}

export function RiskListTab({ projectId, targetType, assetId, flowId, risks, canWrite, aiPolicy, role, onChanged }: RiskListTabProps) {
  const targetRisks = useMemo(
    () =>
      risks.filter((risk) =>
        targetType === "NODE" ? risk.target_type === "NODE" && risk.asset_id === assetId : risk.target_type === "FLOW" && risk.flow_id === flowId,
      ),
    [risks, targetType, assetId, flowId],
  );
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draftTree, setDraftTree] = useState<RiskConditionTree | null>(null);
  const [openMenuId, setOpenMenuId] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newSeverity, setNewSeverity] = useState("High");
  const [newRequired, setNewRequired] = useState("ANONYMOUS");
  const [newGranted, setNewGranted] = useState("STANDARD_USER");
  const [newTree, setNewTree] = useState<RiskConditionTree>(() => defaultConditionForTarget(targetType));
  const [busy, setBusy] = useState<string | null>(null);

  const showAi = canWrite && role !== "DEV_INFRA" && aiPolicy === "CLOUD_ZDR";

  useEffect(() => {
    if (!openMenuId) return;
    const onPointerDown = (event: MouseEvent) => {
      const target = event.target as HTMLElement | null;
      if (!target?.closest(`[data-risk-menu="${openMenuId}"]`)) setOpenMenuId(null);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpenMenuId(null);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [openMenuId]);

  const review = async (risk: DiagramRisk, status: DiagramRisk["review_status"]) => {
    setBusy(`review-${risk.risk_id}`);
    try {
      await apiFetch(`/projects/${projectId}/risks/${risk.risk_id}`, {
        method: "PATCH",
        body: JSON.stringify({
          review_status: status,
          ...(status === "MITIGATED" ? { compensating_control: "Đã có kiểm soát chặn" } : {}),
        }),
      });
      toast("success", "Đã cập nhật rủi ro", `${risk.rule_id} · ${REVIEW_STATUS_LABELS[status] ?? status}`);
      await onChanged();
    } catch (err) {
      toast("error", "Không cập nhật được rủi ro", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const saveCondition = async (risk: DiagramRisk) => {
    if (!draftTree) return;
    setBusy(`condition-${risk.risk_id}`);
    try {
      await apiFetch(`/projects/${projectId}/risks/${risk.risk_id}`, {
        method: "PATCH",
        body: JSON.stringify({ condition_tree: draftTree }),
      });
      toast("success", "Đã lưu điều kiện", risk.rule_id);
      setEditingId(null);
      setDraftTree(null);
      await onChanged();
    } catch (err) {
      toast("error", "Không lưu được điều kiện", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const removeRisk = async (risk: DiagramRisk) => {
    setBusy(`delete-${risk.risk_id}`);
    try {
      await apiFetch(`/projects/${projectId}/risks/${risk.risk_id}`, { method: "DELETE" });
      toast("success", "Đã xóa rủi ro", risk.rule_id);
      await onChanged();
    } catch (err) {
      toast("error", "Không xóa được rủi ro", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const createManual = async () => {
    if (!newTitle.trim()) {
      toast("error", "Thiếu tiêu đề", "Nhập tiêu đề rủi ro thủ công.");
      return;
    }
    setBusy("create");
    try {
      await apiFetch(`/projects/${projectId}/risks`, {
        method: "POST",
        body: JSON.stringify({
          target_type: targetType,
          asset_id: targetType === "NODE" ? assetId : null,
          flow_id: targetType === "FLOW" ? flowId : null,
          rule_id: `MANUAL-${Date.now().toString(36).toUpperCase()}`,
          source_origin: "MANUAL",
          sources: ["MANUAL"],
          title: newTitle.trim(),
          severity: newSeverity,
          confidence: "INFERRED",
          review_status: "PENDING",
          required_privilege: newRequired,
          granted_privilege: newGranted,
          condition_tree: newTree,
          exploit_action_template: newTitle.trim(),
        }),
      });
      toast("success", "Đã thêm rủi ro thủ công", newTitle.trim());
      setAdding(false);
      setNewTitle("");
      setNewTree(defaultConditionForTarget(targetType));
      await onChanged();
    } catch (err) {
      toast("error", "Không thêm được rủi ro", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const runAi = async () => {
    setBusy("ai");
    try {
      const result = await apiFetch<AiEnrichResponse>(`/projects/${projectId}/risks/ai-enrich`, { method: "POST" });
      toast(
        "success",
        "AI gợi ý hoàn tất",
        `${result.created} gợi ý mới · ${result.skipped} bỏ qua · ${result.dropped} loại bỏ`,
      );
      await onChanged();
    } catch (err) {
      toast("error", "AI gợi ý thất bại", errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const toggleEditing = (risk: DiagramRisk) => {
    const editing = editingId === risk.risk_id;
    setEditingId(editing ? null : risk.risk_id);
    setDraftTree(editing ? null : risk.condition_tree);
  };

  return (
    <div className="min-w-0 space-y-3" data-testid="risk-panel">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <h3 className="text-card-title font-semibold">Rủi ro &amp; Điều kiện ({targetRisks.length})</h3>
          <p className="text-badge text-muted">Điều kiện AND/OR tối đa 2 cấp · duyệt nhanh trước khi mô phỏng.</p>
        </div>
        {canWrite ? (
          <div className="flex shrink-0 items-center gap-1.5">
            {showAi ? (
              <Button
                size="sm"
                variant="secondary"
                data-testid="risk-ai-enrich"
                disabled={busy === "ai"}
                loading={busy === "ai"}
                title="Gợi ý rủi ro bằng AI (Zero-leak)"
                icon={<Sparkles size={13} strokeWidth={1.75} />}
                onClick={() => void runAi()}
              >
                AI gợi ý
              </Button>
            ) : null}
            <Button
              size="sm"
              variant="primary"
              data-testid="risk-add-manual"
              icon={<Plus size={13} strokeWidth={1.75} />}
              onClick={() => {
                setAdding((open) => !open);
                setNewTree(defaultConditionForTarget(targetType));
              }}
            >
              Thêm
            </Button>
          </div>
        ) : null}
      </div>

      {adding ? (
        <section className="space-y-2 rounded-card border border-subtle bg-canvas p-3" data-testid="risk-manual-form">
          <p className="text-badge font-semibold uppercase tracking-wide text-muted">Rủi ro thủ công</p>
          <label className="flex flex-col gap-1 text-body">
            <span className="text-badge font-semibold uppercase tracking-wide text-muted">Tiêu đề</span>
            <input
              value={newTitle}
              data-testid="risk-manual-title"
              onChange={(event) => setNewTitle(event.target.value)}
              placeholder="Ví dụ: Thiếu xác thực tại cổng vào"
              className="min-w-0 rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            />
          </label>
          <div className="grid gap-2 sm:grid-cols-3">
            <Select
              label="Mức độ"
              value={newSeverity}
              data-testid="risk-manual-severity"
              onChange={(event) => setNewSeverity(event.target.value)}
              options={SEVERITIES.map((item) => ({ value: item, label: item }))}
            />
            <Select
              label="Quyền cần"
              value={newRequired}
              data-testid="risk-manual-required"
              onChange={(event) => setNewRequired(event.target.value)}
              options={PRIVILEGE_TIERS.map((tier) => ({ value: tier.value, label: tier.label }))}
            />
            <Select
              label="Quyền đạt được"
              value={newGranted}
              data-testid="risk-manual-granted"
              onChange={(event) => setNewGranted(event.target.value)}
              options={PRIVILEGE_TIERS.map((tier) => ({ value: tier.value, label: tier.label }))}
            />
          </div>
          <ConditionBuilder value={newTree} onChange={setNewTree} testIdPrefix="manual-condition" />
          <div className="flex justify-end gap-2">
            <Button size="sm" onClick={() => setAdding(false)}>
              Hủy
            </Button>
            <Button size="sm" variant="primary" data-testid="risk-manual-save" loading={busy === "create"} onClick={() => void createManual()}>
              Lưu rủi ro
            </Button>
          </div>
        </section>
      ) : null}

      {targetRisks.length === 0 ? (
        <p className="border-y border-subtle py-3 text-body text-muted">
          Chưa có rủi ro cho mục tiêu này. Bấm Tự sinh rủi ro trong menu ⋯ của thanh công cụ hoặc thêm thủ công.
        </p>
      ) : (
        <div className="space-y-2">
          {targetRisks.map((risk) => {
            const editing = editingId === risk.risk_id;
            const menuOpen = openMenuId === risk.risk_id;
            const visibleSources = risk.sources.filter((source) => {
              if (!risk.mitre_technique) return true;
              return source.trim().toUpperCase() !== `MITRE:${risk.mitre_technique}`.toUpperCase();
            });
            return (
              <article
                key={risk.risk_id}
                data-testid={`risk-card-${risk.rule_id}`}
                className="min-w-0 space-y-2 rounded-card border border-subtle bg-surface p-3"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Badge tone={severityTone(risk.severity)}>{risk.severity}</Badge>
                    <span className="font-mono text-[10.5px] font-semibold text-muted">{risk.rule_id}</span>
                    <Badge tone={risk.review_status === "CONFIRMED" ? "pass" : risk.review_status === "MITIGATED" ? "advisory" : risk.review_status === "DISMISSED" ? "neutral" : "medium"}>
                      {REVIEW_STATUS_LABELS[risk.review_status] ?? risk.review_status}
                    </Badge>
                    <span className="text-[10.5px] text-muted">{CONFIDENCE_LABELS[risk.confidence] ?? risk.confidence}</span>
                  </div>
                  <p className="break-words text-body font-semibold text-ink">{risk.title}</p>
                </div>

                <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted">
                  <span>
                    Quyền: <strong className="font-medium text-ink">{privilegeLabel(risk.required_privilege)}</strong> →{" "}
                    <strong className="font-medium text-ink">{privilegeLabel(risk.granted_privilege)}</strong>
                  </span>
                  {risk.mitre_technique ? <span>MITRE {risk.mitre_technique}</span> : null}
                  {visibleSources.length > 0 ? <span className="min-w-0 break-words">{visibleSources.join(" · ")}</span> : null}
                </div>

                <p className="break-words rounded-md bg-canvas px-2 py-1.5 text-[11.5px] text-ink" data-testid={`risk-condition-summary-${risk.rule_id}`}>
                  {conditionSummary(risk.condition_tree)}
                </p>
                {risk.compensating_control ? (
                  <p className="text-[11px] text-pass">Kiểm soát bù trừ: {risk.compensating_control}</p>
                ) : null}
                {risk.exploit_action_template ? <p className="break-words text-[11.5px] text-muted">{risk.exploit_action_template}</p> : null}

                {editing ? (
                  <div className="space-y-2 border-t border-subtle pt-2">
                    <ConditionBuilder
                      value={draftTree ?? risk.condition_tree}
                      onChange={setDraftTree}
                      disabled={busy === `condition-${risk.risk_id}`}
                      testIdPrefix={`risk-condition-${risk.rule_id}`}
                    />
                    <div className="flex justify-end gap-2">
                      <Button
                        size="sm"
                        onClick={() => {
                          setEditingId(null);
                          setDraftTree(null);
                        }}
                      >
                        Hủy
                      </Button>
                      <Button
                        size="sm"
                        variant="primary"
                        data-testid={`risk-save-condition-${risk.rule_id}`}
                        loading={busy === `condition-${risk.risk_id}`}
                        onClick={() => void saveCondition(risk)}
                      >
                        Lưu điều kiện
                      </Button>
                    </div>
                  </div>
                ) : null}

                {canWrite ? (
                  <div className="flex items-center gap-1.5 border-t border-subtle pt-2">
                    {risk.review_status === "PENDING" ? (
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`risk-review-confirm-${risk.rule_id}`}
                        disabled={busy !== null}
                        onClick={() => void review(risk, "CONFIRMED")}
                      >
                        Xác nhận
                      </Button>
                    ) : (
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`risk-quick-edit-condition-${risk.rule_id}`}
                        disabled={busy !== null}
                        onClick={() => toggleEditing(risk)}
                      >
                        {editing ? "Đóng điều kiện" : "Sửa điều kiện"}
                      </Button>
                    )}
                    <div className="relative ml-auto" data-risk-menu={risk.risk_id}>
                      <button
                        type="button"
                        data-testid={`risk-more-${risk.rule_id}`}
                        aria-label={`Thao tác khác cho ${risk.rule_id}`}
                        title="Thao tác khác"
                        aria-haspopup="menu"
                        aria-expanded={menuOpen}
                        onClick={() => setOpenMenuId(menuOpen ? null : risk.risk_id)}
                        className="rounded p-1 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                      >
                        <MoreHorizontal size={15} strokeWidth={1.75} />
                      </button>
                      {menuOpen ? (
                        <div
                          role="menu"
                          data-testid={`risk-more-panel-${risk.rule_id}`}
                          className="absolute right-0 top-full z-50 mt-1 w-52 rounded-md border border-subtle bg-surface p-1 shadow-lg"
                        >
                          <button
                            type="button"
                            role="menuitem"
                            data-testid={`risk-review-mitigate-${risk.rule_id}`}
                            disabled={busy !== null}
                            onClick={() => {
                              setOpenMenuId(null);
                              void review(risk, "MITIGATED");
                            }}
                            className={MENU_ITEM_CLASS}
                          >
                            Đã có kiểm soát chặn
                          </button>
                          <button
                            type="button"
                            role="menuitem"
                            data-testid={`risk-edit-condition-${risk.rule_id}`}
                            disabled={busy !== null}
                            onClick={() => {
                              setOpenMenuId(null);
                              toggleEditing(risk);
                            }}
                            className={MENU_ITEM_CLASS}
                          >
                            Sửa điều kiện AND/OR
                          </button>
                          <button
                            type="button"
                            role="menuitem"
                            data-testid={`risk-review-dismiss-${risk.rule_id}`}
                            disabled={busy !== null}
                            onClick={() => {
                              setOpenMenuId(null);
                              void review(risk, "DISMISSED");
                            }}
                            className={MENU_ITEM_CLASS}
                          >
                            Bỏ qua
                          </button>
                          <div className="my-1 border-t border-subtle" />
                          <button
                            type="button"
                            role="menuitem"
                            data-testid={`risk-delete-${risk.rule_id}`}
                            disabled={busy !== null}
                            onClick={() => {
                              setOpenMenuId(null);
                              void removeRisk(risk);
                            }}
                            className={`${MENU_ITEM_CLASS} text-danger`}
                          >
                            <Trash2 size={13} strokeWidth={1.75} /> Xóa
                          </button>
                        </div>
                      ) : null}
                    </div>
                  </div>
                ) : null}
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}

export { RiskListTab as RiskPanel };
