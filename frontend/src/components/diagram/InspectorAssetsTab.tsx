import { useMemo, useState } from "react";
import { Check, ChevronDown, ChevronRight, Copy, Plus, Search } from "lucide-react";

import { AssetIcon } from "./assetIcon";
import { useCopy } from "./useCopy";
import { Badge, Button } from "../ui";
import {
  componentTypeForAsset,
  componentTypeIconKey,
  componentTypeShortLabel,
  exposureFlagChips,
  findingsForAsset,
  formatSelectorChips,
  highestFindingSummary,
  peopleActorChips,
  severityTone,
  zoneOrder,
} from "../../lib/diagram";
import type { Asset, Finding } from "../../lib/types";

const STANDARD_ZONES = ["EXTERNAL", "DMZ", "APP", "DATA"];

export interface InspectorAssetsTabProps {
  assets: Asset[];
  findings: Finding[];
  loading: boolean;
  canWrite: boolean;
  onOpenAsset: (asset: Asset) => void;
  onAddAsset: () => void;
}

export function InspectorAssetsTab({ assets, findings, loading, canWrite, onOpenAsset, onAddAsset }: InspectorAssetsTabProps) {
  const [assetSearch, setAssetSearch] = useState("");
  const [zoneFilter, setZoneFilter] = useState("ALL");
  const [collapsedZones, setCollapsedZones] = useState<Record<string, boolean>>({});
  const { copiedKey, copy } = useCopy();

  const zones = useMemo(() => {
    const ordered = [...STANDARD_ZONES];
    for (const zone of zoneOrder(assets)) {
      if (!ordered.includes(zone)) ordered.push(zone);
    }
    return ordered;
  }, [assets]);

  const filteredAssets = useMemo(() => {
    const term = assetSearch.trim().toLowerCase();
    return assets.filter((asset) => {
      const zone = (asset.zone || "APP").toUpperCase();
      if (zoneFilter !== "ALL" && zone !== zoneFilter) return false;
      if (!term) return true;
      const haystack = [
        asset.asset_key,
        asset.owner_team,
        zone,
        asset.lifecycle_status,
        ...formatSelectorChips(asset.selectors),
        ...peopleActorChips(asset),
        ...exposureFlagChips(asset.exposure_flags).map((chip) => chip.label),
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(term);
    });
  }, [assets, assetSearch, zoneFilter]);

  const groupedAssets = useMemo(() => {
    const groups = new Map<string, Asset[]>();
    for (const zone of zones) groups.set(zone, []);
    for (const asset of filteredAssets) {
      const zone = (asset.zone || "APP").toUpperCase();
      const list = groups.get(zone) ?? [];
      list.push(asset);
      groups.set(zone, list);
    }
    return zones
      .map((zone) => ({ zone, items: groups.get(zone) ?? [] }))
      .filter((group) => group.items.length > 0 || zoneFilter === group.zone);
  }, [filteredAssets, zones, zoneFilter]);

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="shrink-0 space-y-2 border-b border-subtle px-3 py-2.5">
        <div className="flex items-center gap-2">
          <div className="relative min-w-0 flex-1">
            <Search size={14} strokeWidth={1.75} className="pointer-events-none absolute left-2 top-1/2 -translate-y-1/2 text-muted" />
            <input
              value={assetSearch}
              onChange={(event) => setAssetSearch(event.target.value)}
              data-testid="inspector-search"
              placeholder="Tìm asset, đội ngũ, selector…"
              aria-label="Tìm asset"
              className="w-full rounded-md border border-subtle bg-canvas py-1.5 pl-7 pr-2 text-body text-ink placeholder:text-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            />
          </div>
          {canWrite ? (
            <Button
              size="sm"
              variant="secondary"
              data-testid="inspector-add-asset"
              icon={<Plus size={14} strokeWidth={1.75} />}
              onClick={onAddAsset}
            >
              Thêm
            </Button>
          ) : null}
        </div>
        <div className="flex items-center gap-2">
          <label htmlFor="zone-filter-select" className="shrink-0 text-badge font-medium text-muted">
            Zone
          </label>
          <select
            id="zone-filter-select"
            data-testid="zone-filter-select"
            value={zoneFilter}
            onChange={(event) => setZoneFilter(event.target.value)}
            className="min-w-0 flex-1 rounded-md border border-subtle bg-surface px-2 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          >
            {["ALL", ...zones].map((zone) => {
              const count = zone === "ALL" ? assets.length : assets.filter((asset) => (asset.zone || "APP").toUpperCase() === zone).length;
              return (
                <option key={zone} value={zone}>
                  {zone === "ALL" ? `Tất cả (${count})` : `${zone} (${count})`}
                </option>
              );
            })}
          </select>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto px-3 py-2.5">
        {loading ? (
          <p className="py-6 text-center text-body text-muted">Đang tải registry…</p>
        ) : groupedAssets.length === 0 ? (
          <p className="py-6 text-center text-body text-muted">Không tìm thấy asset phù hợp.</p>
        ) : (
          <div className="space-y-4">
            {groupedAssets.map(({ zone, items }) => {
              const collapsed = collapsedZones[zone] === true;
              return (
                <section key={zone} data-testid={`zone-group-${zone}`} data-collapsed={collapsed ? "true" : "false"}>
                  <button
                    type="button"
                    data-testid={`zone-group-toggle-${zone}`}
                    aria-expanded={!collapsed}
                    onClick={() => setCollapsedZones((prev) => ({ ...prev, [zone]: !collapsed }))}
                    className="flex w-full items-center gap-1.5 px-1 py-1 text-left hover:bg-[#f8fafc] dark:hover:bg-[#1e293b] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                  >
                    {collapsed ? (
                      <ChevronRight size={14} strokeWidth={1.75} className="text-muted" />
                    ) : (
                      <ChevronDown size={14} strokeWidth={1.75} className="text-muted" />
                    )}
                    <span className="text-[11px] font-semibold uppercase tracking-wide text-muted">{zone}</span>
                    <span className="text-[11px] font-medium tabular-nums text-muted">{items.length}</span>
                  </button>
                  {!collapsed ? (
                    <div className="accordion-panel mt-1 border-t border-subtle">
                      {items.length === 0 ? (
                        <p className="px-1 py-2 text-badge text-muted">Chưa có asset trong zone này.</p>
                      ) : (
                        <div className="divide-y divide-subtle">
                          {items.map((asset) => {
                            const assetFindings = findingsForAsset(findings, asset.asset_key);
                            const summary = highestFindingSummary(assetFindings);
                            const selectorChips = [...formatSelectorChips(asset.selectors), ...peopleActorChips(asset)];
                            const componentType = componentTypeForAsset(asset);
                            const copied = copiedKey === `asset:${asset.asset_key}`;
                            return (
                              <div
                                key={asset.asset_id}
                                role="button"
                                tabIndex={0}
                                data-testid={`asset-card-${asset.asset_key}`}
                                data-component-type={componentType}
                                onClick={() => onOpenAsset(asset)}
                                onKeyDown={(event) => {
                                  if (event.key === "Enter" || event.key === " ") {
                                    event.preventDefault();
                                    onOpenAsset(asset);
                                  }
                                }}
                                className="group flex w-full cursor-pointer items-start gap-2 px-1 py-2.5 text-left hover:bg-[#f8fafc] dark:hover:bg-[#1e293b] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                              >
                                <AssetIcon iconKey={componentTypeIconKey(componentType)} size={15} className="mt-0.5 shrink-0 text-muted" />
                                <div className="min-w-0 flex-1">
                                  <div className="flex min-w-0 items-center gap-1.5">
                                    <span className="min-w-0 flex-1 truncate font-mono text-[12px] font-medium text-ink" title={asset.asset_key}>
                                      {asset.asset_key}
                                    </span>
                                    {summary ? (
                                      <Badge
                                        tone={severityTone(summary.severity)}
                                        className="shrink-0 px-1.5 py-0 text-[10px]"
                                        title={`${summary.total} findings đang mở`}
                                      >
                                        {summary.count} {summary.severity}
                                      </Badge>
                                    ) : null}
                                    <button
                                      type="button"
                                      data-testid={`copy-asset-${asset.asset_key}`}
                                      data-copied={copied ? "true" : "false"}
                                      aria-label={`Sao chép asset_key ${asset.asset_key}`}
                                      title={copied ? "Đã sao chép" : "Sao chép asset_key"}
                                      onClick={(event) => {
                                        event.stopPropagation();
                                        copy(`asset:${asset.asset_key}`, asset.asset_key);
                                      }}
                                      className="shrink-0 rounded p-0.5 text-muted hover:bg-canvas hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                                    >
                                      {copied ? (
                                        <Check size={13} strokeWidth={1.75} className="text-pass" />
                                      ) : (
                                        <Copy size={13} strokeWidth={1.75} />
                                      )}
                                    </button>
                                  </div>
                                  <div className="mt-0.5 flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-[11px] text-muted">
                                    <span className="font-medium text-ink">{asset.owner_team}</span>
                                    <span aria-hidden="true">·</span>
                                    <span>{componentTypeShortLabel(componentType)}</span>
                                    {selectorChips.slice(0, 2).map((chip) => (
                                      <span key={chip} className="min-w-0 truncate" title={chip}>
                                        <span aria-hidden="true">· </span>
                                        <span className="font-mono">{chip}</span>
                                      </span>
                                    ))}
                                  </div>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  ) : null}
                </section>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
