import { useMemo, useState } from "react";
import { Crown, GitMerge, MapPin, ShieldCheck } from "lucide-react";
import { api, errorMessage } from "../../lib/api";
import type { GraphNode, Project } from "../../lib/types";
import { toast } from "../../stores/toast";
import { Badge, Button, ErrorBanner, InfoNote, Select } from "../../components/ui";

function rawKeysOf(node: GraphNode): string[] {
  if (node.member_keys && node.member_keys.length > 0) return node.member_keys;
  if (node.key.startsWith("nd:")) return [node.key.slice(3)];
  return [node.key];
}

export function GraphOverridePanel({
  project,
  node,
  nodes,
  canWrite,
  onChanged,
  onMerged,
}: {
  project: Project;
  node: GraphNode;
  nodes: GraphNode[];
  canWrite: boolean;
  onChanged: () => Promise<void> | void;
  onMerged?: () => void;
}) {
  const readOnly = !canWrite || project.status === "FINALIZED";
  const members = rawKeysOf(node);
  const [rawKey, setRawKey] = useState(members[0] ?? node.key);
  const [reason, setReason] = useState(String(node.attributes?.crown_jewel_reason ?? ""));
  const [trustBoundary, setTrustBoundary] = useState(node.trust_boundary ?? "");
  const [zone, setZone] = useState(node.zone ?? "");
  const [mergeTarget, setMergeTarget] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const targetOptions = useMemo(() => {
    const options: { key: string; label: string }[] = [];
    for (const candidate of nodes) {
      for (const key of rawKeysOf(candidate)) {
        if (key === rawKey) continue;
        options.push({
          key,
          label: candidate.member_count > 1 ? `${candidate.label} · ${key}` : candidate.label,
        });
      }
    }
    return options;
  }, [nodes, rawKey]);

  const toggleCrown = async () => {
    if (readOnly) return;
    setBusy("crown");
    setError(null);
    try {
      const next = !node.is_crown_jewel;
      await api.graph.overrideNode(project.id, rawKey, {
        is_crown_jewel: next,
        crown_jewel_reason: next ? reason.trim() || "Gắn thủ công (Manual Override)" : undefined,
      });
      toast.success(next ? "Đã đánh dấu Crown Jewel" : "Đã bỏ đánh dấu Crown Jewel", node.label);
      await onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const saveBoundary = async () => {
    if (readOnly) return;
    const nextTrust = trustBoundary.trim();
    const nextZone = zone.trim();
    if (!nextTrust) {
      setError("Trust Boundary không được để trống.");
      return;
    }
    const payload: { trust_boundary?: string; zone?: string } = {};
    if (nextTrust !== (node.trust_boundary ?? "")) payload.trust_boundary = nextTrust;
    if (nextZone !== (node.zone ?? "")) payload.zone = nextZone || "Không xác định";
    if (Object.keys(payload).length === 0) {
      setError("Chưa thay đổi Trust Boundary hoặc Zone.");
      return;
    }
    setBusy("boundary");
    setError(null);
    try {
      await api.graph.overrideNode(project.id, rawKey, payload);
      toast.success("Đã cập nhật Trust Boundary / Zone", node.label);
      await onChanged();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  const merge = async () => {
    if (readOnly || !mergeTarget) return;
    setBusy("merge");
    setError(null);
    try {
      const res = await api.graph.mergeNodes(project.id, { source_key: rawKey, target_key: mergeTarget });
      toast.success(
        "Đã gộp thành phần",
        `Chuyển ${res.moved_edges} luồng, gộp ${res.merged_edges} luồng, chuyển ${res.moved_findings} phát hiện`,
      );
      await onChanged();
      onMerged?.();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(null);
    }
  };

  return (
    <section data-testid="graph-override-panel" className="border-t border-subtle pt-4">
      <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider text-muted">
        <ShieldCheck className="h-3.5 w-3.5" aria-hidden />
        Manual Override (3 thao tác)
      </h3>
      {readOnly ? (
        <InfoNote>
          {project.status === "FINALIZED" ? "Dự án đã FINALIZED — không thể Manual Override." : "Vai trò hiện tại chỉ được xem dữ liệu."}
        </InfoNote>
      ) : null}
      {members.length > 1 ? (
        <div className="mb-3">
          <label htmlFor="override-raw-node" className="evat-label">
            Thành phần áp dụng trong khối
          </label>
          <Select id="override-raw-node" data-testid="override-raw-node" value={rawKey} onChange={(event) => setRawKey(event.target.value)}>
            {members.map((key) => (
              <option key={key} value={key}>
                {key}
              </option>
            ))}
          </Select>
        </div>
      ) : (
        <p className="mb-3 text-[10px] text-muted" data-testid="override-raw-node">
          Khóa thành phần: <span className="font-mono text-ink">{rawKey}</span>
        </p>
      )}

      {node.manual_overrides && node.manual_overrides.length > 0 ? (
        <div className="mb-3 flex flex-wrap items-center gap-1.5">
          <span className="text-[10px] text-muted">Trường đã override:</span>
          {node.manual_overrides.map((field) => (
            <Badge key={field} tone="primary" className="font-mono">
              {field}
            </Badge>
          ))}
        </div>
      ) : null}
      {node.merged_from_keys && node.merged_from_keys.length > 0 ? (
        <p className="mb-3 text-[10px] text-muted">
          Đã gộp từ: <span className="font-mono text-ink">{node.merged_from_keys.join(", ")}</span>
        </p>
      ) : null}

      <div className="space-y-3">
        <div className="rounded-lg border border-subtle bg-canvas/40 px-3 py-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <p className="flex items-center gap-1.5 text-[12px] font-semibold text-ink">
                <Crown className="h-3.5 w-3.5 text-critical" aria-hidden />
                Crown Jewel
              </p>
              <p className="mt-0.5 text-[10px] text-muted">Gắn/bỏ thủ công; re-ingest vẫn bảo toàn giá trị override.</p>
            </div>
            <Button
              variant={node.is_crown_jewel ? "danger" : "secondary"}
              size="sm"
              loading={busy === "crown"}
              disabled={readOnly || busy !== null}
              onClick={() => void toggleCrown()}
              data-testid="override-crown-toggle"
            >
              {node.is_crown_jewel ? "Bỏ Crown Jewel" : "Đánh dấu Crown Jewel"}
            </Button>
          </div>
          <input
            className="evat-input mt-2"
            data-testid="override-reason"
            placeholder="Lý do (tùy chọn khi đánh dấu Crown Jewel)"
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            disabled={readOnly || node.is_crown_jewel}
            maxLength={500}
          />
        </div>

        <div className="rounded-lg border border-subtle bg-canvas/40 px-3 py-2.5">
          <p className="flex items-center gap-1.5 text-[12px] font-semibold text-ink">
            <MapPin className="h-3.5 w-3.5 text-primary" aria-hidden />
            Trust Boundary &amp; Zone
          </p>
          <div className="mt-2 grid gap-2 sm:grid-cols-2">
            <div>
              <label htmlFor="override-trust-input" className="evat-label">
                Trust Boundary
              </label>
              <input
                id="override-trust-input"
                className="evat-input"
                data-testid="override-trust-input"
                value={trustBoundary}
                onChange={(event) => setTrustBoundary(event.target.value)}
                disabled={readOnly}
                maxLength={120}
              />
            </div>
            <div>
              <label htmlFor="override-zone-input" className="evat-label">
                Zone
              </label>
              <input
                id="override-zone-input"
                className="evat-input"
                data-testid="override-zone-input"
                value={zone}
                onChange={(event) => setZone(event.target.value)}
                disabled={readOnly}
                maxLength={120}
              />
            </div>
          </div>
          <div className="mt-2 flex justify-end">
            <Button
              variant="secondary"
              size="sm"
              loading={busy === "boundary"}
              disabled={readOnly || busy !== null}
              onClick={() => void saveBoundary()}
              data-testid="override-boundary-save"
            >
              Lưu Trust Boundary / Zone
            </Button>
          </div>
        </div>

        <div className="rounded-lg border border-subtle bg-canvas/40 px-3 py-2.5">
          <p className="flex items-center gap-1.5 text-[12px] font-semibold text-ink">
            <GitMerge className="h-3.5 w-3.5 text-warn" aria-hidden />
            Gộp 2 node bị tách nhầm
          </p>
          <p className="mt-0.5 text-[10px] text-muted">
            Node hiện tại (source) sẽ được gộp vào node đích; cạnh, phát hiện và khóa nguồn được ánh xạ lại khi re-ingest.
          </p>
          <div className="mt-2 flex flex-wrap items-end gap-2">
            <div className="min-w-[200px] flex-1">
              <label htmlFor="override-merge-target" className="evat-label">
                Node đích
              </label>
              <Select
                id="override-merge-target"
                data-testid="override-merge-target"
                value={mergeTarget}
                onChange={(event) => setMergeTarget(event.target.value)}
                disabled={readOnly || targetOptions.length === 0}
              >
                <option value="">— Chọn node đích —</option>
                {targetOptions.map((option) => (
                  <option key={option.key} value={option.key}>
                    {option.label}
                  </option>
                ))}
              </Select>
            </div>
            <Button
              variant="danger"
              size="sm"
              loading={busy === "merge"}
              disabled={readOnly || busy !== null || !mergeTarget}
              onClick={() => void merge()}
              data-testid="override-merge-button"
            >
              Gộp node
            </Button>
          </div>
        </div>
      </div>
      {error ? (
        <div className="mt-2">
          <ErrorBanner message={error} />
        </div>
      ) : null}
    </section>
  );
}
