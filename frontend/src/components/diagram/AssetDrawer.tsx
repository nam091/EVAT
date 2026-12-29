import { useEffect, useMemo, useState } from "react";
import { ExternalLink } from "lucide-react";

import { AssetIcon } from "./assetIcon";
import { RiskListTab } from "./simulation/RiskListTab";
import {
  AssetFindingsSection,
  AssetFlagsSection,
  AssetLinkedFlowsSection,
  AssetSelectorsSection,
} from "./AssetDrawerSections";
import {
  FLAG_SOURCES_KEY,
  IDENTITY_FLAG_KEYS,
  KNOWN_FLAGS,
  LIFECYCLES,
  ZONES,
  flagSourceLabel,
  flagSourcesFromSelectors,
  parseSelectorInput,
  selectorValueToInput,
  type SelectorRow,
} from "./assetDrawerUtils";
import { Badge, Button, Drawer, Select, Tabs } from "../ui";
import { apiFetch, errorMessage } from "../../lib/api";
import {
  IDENTITY_CONTROL_FLAGS,
  PRIVILEGE_TIERS,
  componentTypeForAsset,
  componentTypeIconKey,
  componentTypeOptions,
  findingsForAsset,
  highestFindingSummary,
  severityTone,
} from "../../lib/diagram";
import { navigate } from "../../lib/router";
import type { Asset, DiagramRisk, Finding, Flow } from "../../lib/types";
import { toast } from "../../stores/toast";

export interface AssetDrawerProps {
  asset: Asset | null;
  open: boolean;
  onClose: () => void;
  projectId: string;
  findings: Finding[];
  flows: Flow[];
  canWrite: boolean;
  onSaved: () => Promise<void> | void;
  onOpenFlow?: (flow: Flow) => void;
  risks?: DiagramRisk[];
  aiPolicy?: string | null;
  role?: string;
  onRisksChanged?: () => Promise<void> | void;
}

export function AssetDrawer({
  asset,
  open,
  onClose,
  projectId,
  findings,
  flows,
  canWrite,
  onSaved,
  onOpenFlow,
  risks = [],
  aiPolicy = null,
  role,
  onRisksChanged,
}: AssetDrawerProps) {
  const [tab, setTab] = useState("info");
  const [ownerTeam, setOwnerTeam] = useState("");
  const [zone, setZone] = useState("APP");
  const [lifecycle, setLifecycle] = useState("ACTIVE");
  const [componentType, setComponentType] = useState<string>("service_api");
  const [selectorRows, setSelectorRows] = useState<SelectorRow[]>([]);
  const [flags, setFlags] = useState<Record<string, boolean>>({});
  const [flagSources, setFlagSources] = useState<Record<string, string>>({});
  const [privilegeTier, setPrivilegeTier] = useState("STANDARD_USER");
  const [actorLabel, setActorLabel] = useState("");
  const [hasMfa, setHasMfa] = useState(false);
  const [hasPamJit, setHasPamJit] = useState(false);
  const [endpointEdr, setEndpointEdr] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!asset) return;
    setTab("info");
    setOwnerTeam(asset.owner_team);
    setZone(asset.zone || "APP");
    setLifecycle(asset.lifecycle_status || "ACTIVE");
    setComponentType(componentTypeForAsset(asset));
    setSelectorRows(
      Object.entries(asset.selectors ?? {})
        .filter(([key]) => key !== "component_type" && key !== "privilege_tier" && key !== "actor_label" && key !== FLAG_SOURCES_KEY)
        .map(([key, value]) => ({
          key,
          value: selectorValueToInput(value),
          original: value,
        })),
    );
    setFlags({ ...(asset.exposure_flags ?? {}) });
    setFlagSources(flagSourcesFromSelectors(asset.selectors));
    setPrivilegeTier(String(asset.selectors?.privilege_tier ?? "STANDARD_USER"));
    setActorLabel(String(asset.selectors?.actor_label ?? ""));
    setHasMfa(asset.exposure_flags?.has_mfa === true);
    setHasPamJit(asset.exposure_flags?.has_pam_jit === true);
    setEndpointEdr(asset.exposure_flags?.endpoint_edr === true);
  }, [asset]);

  const assetFindings = useMemo(() => (asset ? findingsForAsset(findings, asset.asset_key) : []), [asset, findings]);
  const summary = useMemo(() => highestFindingSummary(assetFindings), [assetFindings]);
  const linkedFlows = useMemo(
    () => (asset ? flows.filter((flow) => flow.source_asset_key === asset.asset_key || flow.target_asset_key === asset.asset_key) : []),
    [asset, flows],
  );

  if (!asset) return null;

  const zoneOptions = ZONES.includes(zone) ? ZONES : [...ZONES, zone];
  const isPeople = componentType === "people_actor";
  const flagKeys = [
    ...KNOWN_FLAGS.map((item) => item.key),
    ...Object.keys(flags).filter((key) => !KNOWN_FLAGS.some((item) => item.key === key)),
  ].filter((key) => !(isPeople && (IDENTITY_FLAG_KEYS as readonly string[]).includes(key)));
  const targetRiskCount = risks.filter(
    (risk) => risk.target_type === "NODE" && risk.asset_id === asset.asset_id && risk.review_status !== "DISMISSED",
  ).length;

  const handleSave = async () => {
    const selectors: Record<string, unknown> = {};
    for (const row of selectorRows) {
      const key = row.key.trim();
      if (!key || key === "component_type" || key === FLAG_SOURCES_KEY) continue;
      selectors[key] = parseSelectorInput(row.value, row.original, row.isNew === true);
    }
    selectors.component_type = componentType;
    const nextFlags = { ...flags };
    if (isPeople) {
      selectors.privilege_tier = privilegeTier;
      if (actorLabel.trim()) selectors.actor_label = actorLabel.trim();
      nextFlags.has_mfa = hasMfa;
      nextFlags.has_pam_jit = hasPamJit;
      nextFlags.endpoint_edr = endpointEdr;
    } else {
      for (const key of IDENTITY_FLAG_KEYS) delete nextFlags[key];
    }
    setBusy(true);
    try {
      await apiFetch<Asset>(`/projects/${projectId}/assets/${asset.asset_id}`, {
        method: "PATCH",
        body: JSON.stringify({
          owner_team: ownerTeam.trim(),
          zone: zone.trim(),
          selectors,
          exposure_flags: nextFlags,
          lifecycle_status: lifecycle,
        }),
      });
      toast("success", "Đã cập nhật asset", asset.asset_key);
      await onSaved();
      onClose();
    } catch (err) {
      toast("error", "Không cập nhật được asset", errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Drawer
      open={open}
      onClose={onClose}
      title={`Asset · ${asset.asset_key}`}
      width="lg"
      footer={
        tab === "risks" ? (
          <Button onClick={onClose}>Đóng</Button>
        ) : (
          <>
            <Button onClick={onClose}>Hủy</Button>
            {canWrite ? (
              <Button variant="primary" data-testid="asset-save" loading={busy} onClick={() => void handleSave()}>
                Lưu thay đổi
              </Button>
            ) : null}
          </>
        )
      }
    >
      <div className="min-w-0 space-y-4 overflow-x-hidden pb-2" data-testid="asset-drawer">
        <div data-testid="asset-drawer-header" className="flex flex-wrap items-center gap-2">
          <AssetIcon iconKey={componentTypeIconKey(componentType)} size={18} className="text-muted" />
          <span className="min-w-0 flex-1 truncate font-mono text-card-title font-semibold" title={asset.asset_key}>
            {asset.asset_key}
          </span>
          <Badge tone="neutral">{asset.zone}</Badge>
          {summary ? (
            <Badge tone={severityTone(summary.severity)}>
              {summary.count} {summary.severity} · {summary.total} findings
            </Badge>
          ) : (
            <Badge tone="pass">Không có finding mở</Badge>
          )}
        </div>

        <Tabs
          items={[
            { value: "info", label: "Thông tin", testId: "asset-tab-info" },
            { value: "risks", label: "Rủi ro & Điều kiện", badge: targetRiskCount, testId: "asset-tab-risks" },
          ]}
          value={tab}
          onChange={setTab}
        />

        {tab === "risks" ? (
          <RiskListTab
            projectId={projectId}
            targetType="NODE"
            assetId={asset.asset_id}
            risks={risks}
            canWrite={canWrite}
            aiPolicy={aiPolicy}
            role={role}
            onChanged={onRisksChanged ?? onSaved}
          />
        ) : (
          <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="secondary"
            data-testid="asset-open-findings"
            icon={<ExternalLink size={14} strokeWidth={1.75} />}
            onClick={() => navigate(`/projects/${projectId}/findings?asset=${encodeURIComponent(asset.asset_key)}`)}
          >
            Xem Findings của asset
          </Button>
        </div>

        <AssetFindingsSection findings={assetFindings} />

        <section className="grid gap-3 sm:grid-cols-2">
          <label className="flex flex-col gap-1 text-body">
            <span className="text-badge font-semibold uppercase tracking-wide text-muted">Đội ngũ</span>
            <input
              value={ownerTeam}
              disabled={!canWrite}
              data-testid="asset-owner-input"
              onChange={(event) => setOwnerTeam(event.target.value)}
              className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            />
          </label>
          <Select
            label="Loại thành phần"
            value={componentType}
            disabled={!canWrite}
            data-testid="asset-component-type-select"
            onChange={(event) => setComponentType(event.target.value)}
            options={componentTypeOptions()}
          />
          <Select
            label="Zone"
            value={zone}
            disabled={!canWrite}
            data-testid="asset-zone-select"
            onChange={(event) => setZone(event.target.value)}
            options={zoneOptions.map((item) => ({ value: item, label: item }))}
          />
          <Select
            label="Vòng đời"
            value={lifecycle}
            disabled={!canWrite}
            data-testid="asset-lifecycle-select"
            onChange={(event) => setLifecycle(event.target.value)}
            options={LIFECYCLES.map((item) => ({ value: item, label: item }))}
          />
        </section>

        {isPeople ? (
          <section className="min-w-0 space-y-3 rounded-card border border-subtle bg-canvas p-3" data-testid="people-actor-section">
            <p className="text-badge font-semibold uppercase tracking-wide text-muted">Con người &amp; Tài khoản</p>
            <div className="grid gap-3 sm:grid-cols-2">
              <Select
                label="Bậc quyền tài khoản"
                value={privilegeTier}
                disabled={!canWrite}
                data-testid="asset-privilege-tier"
                onChange={(event) => setPrivilegeTier(event.target.value)}
                options={PRIVILEGE_TIERS.map((tier) => ({ value: tier.value, label: tier.label }))}
              />
              <label className="flex flex-col gap-1 text-body">
                <span className="text-badge font-semibold uppercase tracking-wide text-muted">Nhãn vai trò hiển thị</span>
                <input
                  value={actorLabel}
                  disabled={!canWrite}
                  data-testid="asset-actor-label"
                  onChange={(event) => setActorLabel(event.target.value)}
                  placeholder="Khách hàng / Quản trị viên…"
                  className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                />
              </label>
            </div>
            <div className="flex min-w-0 flex-wrap gap-x-4 gap-y-2 text-body">
              {IDENTITY_CONTROL_FLAGS.map((flag) => {
                const checked = flag.key === "has_mfa" ? hasMfa : flag.key === "has_pam_jit" ? hasPamJit : endpointEdr;
                const setter = flag.key === "has_mfa" ? setHasMfa : flag.key === "has_pam_jit" ? setHasPamJit : setEndpointEdr;
                const sourceLabel = flagSourceLabel(flagSources[flag.key]);
                return (
                  <label key={flag.key} className="flex min-w-0 max-w-full flex-wrap items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={!canWrite}
                      data-testid={`asset-identity-${flag.key.replace(/_/g, "-")}`}
                      onChange={(event) => {
                        setter(event.target.checked);
                        setFlagSources((prev) => ({ ...prev, [flag.key]: "MANUAL" }));
                      }}
                      className="h-3.5 w-3.5 shrink-0 accent-[color:var(--primary)]"
                    />
                    <span className="min-w-0 break-words">{flag.label}</span>
                    {sourceLabel ? (
                      <span
                        data-testid={`asset-identity-source-${flag.key.replace(/_/g, "-")}`}
                        className={`shrink-0 whitespace-nowrap rounded px-1 py-0 text-[9.5px] font-semibold ${flagSources[flag.key] === "VERIFIED_INGEST" ? "bg-pass-tint text-pass" : "bg-surface text-muted"}`}
                      >
                        {sourceLabel}
                      </span>
                    ) : null}
                  </label>
                );
              })}
            </div>
          </section>
        ) : null}

        <AssetSelectorsSection rows={selectorRows} canWrite={canWrite} setRows={setSelectorRows} />
        <AssetFlagsSection
          flagKeys={flagKeys}
          flags={flags}
          flagSources={flagSources}
          canWrite={canWrite}
          onToggle={(key, checked) => {
            setFlags((prev) => ({ ...prev, [key]: checked }));
            setFlagSources((prev) => ({ ...prev, [key]: "MANUAL" }));
          }}
        />
        <AssetLinkedFlowsSection flows={linkedFlows} onOpenFlow={onOpenFlow} />
          </div>
        )}
      </div>
    </Drawer>
  );
}
