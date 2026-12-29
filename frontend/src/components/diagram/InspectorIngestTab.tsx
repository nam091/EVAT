import { Cloud, Download, FileJson, FileSpreadsheet, FileText, Network, ShieldAlert, Upload, X } from "lucide-react";

import { FileDropzone } from "./FileDropzone";
import { Button } from "../ui";
import type { IngestPhase } from "../../contexts/IngestJobContext";
import { formatBytes } from "../../lib/format";
import type { AdIngestResult } from "../../lib/ad/types";
import type { CloudIngestResult } from "../../lib/cloud/types";
import type { NetworkIngestResult } from "../../lib/network/types";
import type { IngestJob, K8sIngestResult } from "../../lib/types";

export interface InspectorIngestTabProps {
  canWrite: boolean;
  k8sFiles: { sanitized: File | null; crb: File | null; roles: File | null };
  onK8sFilesChange: (files: { sanitized: File | null; crb: File | null; roles: File | null }) => void;
  vaFiles: File[];
  onVaFilesChange: (files: File[]) => void;
  vaJob: IngestJob | null;
  vaUploadProgress: number | null;
  vaPhase: IngestPhase;
  onIngestK8s: () => void;
  onIngestVa: () => void;
  onImportYaml: () => void;
  onExportYaml: () => void;
  onDownloadTemplate: () => void;
  busy: string | null;
  k8sSummary: K8sIngestResult | null;
  adFiles?: File[];
  onAdFilesChange?: (files: File[]) => void;
  onIngestAd?: () => void;
  adSummary?: AdIngestResult | null;
  cloudFiles?: File[];
  onCloudFilesChange?: (files: File[]) => void;
  onIngestCloud?: () => void;
  cloudSummary?: CloudIngestResult | null;
  enableCloudIac?: boolean;
  networkFiles?: File[];
  onNetworkFilesChange?: (files: File[]) => void;
  onIngestNetwork?: () => void;
  networkSummary?: NetworkIngestResult | null;
}

function mergeFiles(current: File[], incoming: File[]): File[] {
  const seen = new Set(current.map((file) => `${file.name}:${file.size}:${file.lastModified}`));
  const next = [...current];
  for (const file of incoming) {
    const key = `${file.name}:${file.size}:${file.lastModified}`;
    if (!seen.has(key)) {
      seen.add(key);
      next.push(file);
    }
  }
  return next;
}

export function InspectorIngestTab({
  canWrite,
  k8sFiles,
  onK8sFilesChange,
  vaFiles,
  onVaFilesChange,
  vaJob,
  vaUploadProgress,
  vaPhase,
  onIngestK8s,
  onIngestVa,
  onImportYaml,
  onExportYaml,
  onDownloadTemplate,
  busy,
  k8sSummary,
  adFiles = [],
  onAdFilesChange = () => undefined,
  onIngestAd = () => undefined,
  adSummary = null,
  cloudFiles = [],
  onCloudFilesChange = () => undefined,
  onIngestCloud = () => undefined,
  cloudSummary = null,
  enableCloudIac = true,
  networkFiles = [],
  onNetworkFilesChange = () => undefined,
  onIngestNetwork = () => undefined,
  networkSummary = null,
}: InspectorIngestTabProps) {
  if (!canWrite) return null;
  const totalBytes = vaFiles.reduce((sum, file) => sum + file.size, 0);
  const adTotalBytes = adFiles.reduce((sum, file) => sum + file.size, 0);
  const cloudTotalBytes = cloudFiles.reduce((sum, file) => sum + file.size, 0);
  const networkTotalBytes = networkFiles.reduce((sum, file) => sum + file.size, 0);
  const vaActive = vaPhase === "uploading" || vaPhase === "processing";
  return (
    <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-3 py-3">
      <section className="space-y-2 rounded-[10px] border border-subtle p-3">
        <h3 className="flex items-center gap-1.5 text-card-title font-semibold">
          <FileJson size={15} strokeWidth={1.75} className="text-primary" /> Nạp K8s (sanitized JSON)
        </h3>
        <FileDropzone
          label="k8s_*_sanitized.json"
          hint="Kéo thả hoặc chọn file JSON đã sanitize"
          accept=".json,application/json"
          file={k8sFiles.sanitized}
          onFile={(file) => onK8sFilesChange({ ...k8sFiles, sanitized: file })}
          testId="k8s-dropzone"
          inputTestId="k8s-sanitized-input"
          icon={<FileJson size={16} strokeWidth={1.75} />}
        />
        <div className="grid grid-cols-2 gap-2">
          <label className="block text-badge text-muted">
            <span className="font-semibold">clusterrolebindings.json</span>
            <input
              type="file"
              accept=".json,application/json"
              data-testid="k8s-crb-input"
              onChange={(event) => onK8sFilesChange({ ...k8sFiles, crb: event.target.files?.[0] ?? null })}
              className="mt-1 block w-full text-badge text-ink"
            />
          </label>
          <label className="block text-badge text-muted">
            <span className="font-semibold">rbac_roles.json</span>
            <input
              type="file"
              accept=".json,application/json"
              data-testid="k8s-roles-input"
              onChange={(event) => onK8sFilesChange({ ...k8sFiles, roles: event.target.files?.[0] ?? null })}
              className="mt-1 block w-full text-badge text-ink"
            />
          </label>
        </div>
        <Button
          variant="primary"
          size="sm"
          data-testid="k8s-ingest-button"
          loading={busy === "k8s"}
          onClick={onIngestK8s}
          icon={<Upload size={14} strokeWidth={1.75} />}
        >
          Chạy Ingest K8s
        </Button>
        {k8sSummary ? (
          <div data-testid="ingest-k8s-summary" className="rounded-md border border-pass bg-pass-tint px-3 py-2 text-body">
            <p className="font-semibold">
              {k8sSummary.workloads} workload · {k8sSummary.ingresses} ingress · {k8sSummary.rbac_findings} RBAC findings
            </p>
            <p className="mt-0.5 text-muted">
              Findings: +{k8sSummary.findings.created} mới, {k8sSummary.findings.updated} cập nhật · {k8sSummary.unmatched_workloads.length} unmatched
            </p>
            {k8sSummary.decommission.assets_pending.length > 0 ? (
              <p className="mt-0.5 text-muted">
                PENDING_DECOMMISSION: <span className="font-mono">{k8sSummary.decommission.assets_pending.join(", ")}</span>
              </p>
            ) : null}
          </div>
        ) : null}
      </section>

      <section className="space-y-2 rounded-[10px] border border-subtle p-3">
        <h3 className="flex items-center gap-1.5 text-card-title font-semibold">
          <FileSpreadsheet size={15} strokeWidth={1.75} className="text-primary" /> Nạp VA (CSV / Nessus XML)
        </h3>
        <FileDropzone
          label="VA findings CSV hoặc Nessus .nessus"
          hint="Kéo thả hoặc chọn nhiều file .csv / .nessus (tối đa 1GB/file, 2GB/lượt)"
          accept=".csv,.nessus,.xml,text/csv,application/xml,text/xml"
          multiple
          files={vaFiles}
          onFiles={(incoming) => onVaFilesChange(mergeFiles(vaFiles, incoming))}
          testId="va-dropzone"
          inputTestId="va-csv-input"
          icon={<FileSpreadsheet size={16} strokeWidth={1.75} />}
        />
        {vaFiles.length > 0 ? (
          <div data-testid="va-file-list" className="space-y-1 rounded-md border border-subtle bg-canvas/60 p-2">
            <div className="flex items-center justify-between gap-2 text-badge text-muted">
              <span>{vaFiles.length} file</span>
              <span className="tabular-nums" data-testid="va-files-total-size">
                Tổng: {formatBytes(totalBytes)}
              </span>
            </div>
            <ul className="space-y-1">
              {vaFiles.map((file, index) => (
                <li
                  key={`${file.name}-${file.size}-${file.lastModified}-${index}`}
                  data-testid={`va-file-item-${index}`}
                  className="flex items-center gap-1.5 rounded bg-surface px-2 py-1 text-badge"
                >
                  <FileSpreadsheet size={12} strokeWidth={1.75} className="shrink-0 text-primary" />
                  <span className="min-w-0 flex-1 truncate font-mono" title={file.name}>
                    {file.name}
                  </span>
                  <span className="shrink-0 tabular-nums text-muted">{formatBytes(file.size)}</span>
                  <button
                    type="button"
                    aria-label={`Bỏ ${file.name}`}
                    data-testid={`va-file-remove-${index}`}
                    onClick={() => onVaFilesChange(vaFiles.filter((_, itemIndex) => itemIndex !== index))}
                    className="shrink-0 rounded p-0.5 text-muted hover:bg-canvas hover:text-danger focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                  >
                    <X size={12} strokeWidth={1.75} />
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        <Button
          variant="primary"
          size="sm"
          data-testid="va-ingest-button"
          loading={vaPhase === "uploading"}
          disabled={vaFiles.length === 0 || vaActive}
          onClick={onIngestVa}
          icon={<Upload size={14} strokeWidth={1.75} />}
        >
          Chạy Ingest VA
        </Button>
        {vaPhase === "uploading" ? (
          <p className="text-badge text-muted" data-testid="ingest-va-upload-progress">
            Đang tải lên {vaUploadProgress ?? 0}% · {vaFiles.length} file
          </p>
        ) : null}
        {vaJob ? (
          <div data-testid="ingest-va-summary" className="rounded-md border border-pass bg-pass-tint px-3 py-2 text-body">
            <p className="font-semibold">
              {vaJob.records_processed} bản ghi · +{vaJob.findings_created} finding mới, {vaJob.findings_updated} cập nhật
            </p>
            <p className="mt-0.5 text-muted">
              Compliance: {vaJob.compliance_processed} bản ghi · {vaJob.unmapped_groups} nhóm unmapped · {vaJob.files_done}/{vaJob.files_total} file
            </p>
            {vaJob.status === "FAILED" && vaJob.error_message ? (
              <p className="mt-0.5 text-danger" data-testid="ingest-va-error">
                {vaJob.error_message}
              </p>
            ) : null}
          </div>
        ) : null}
      </section>

      <section className="space-y-2 rounded-[10px] border border-subtle p-3">
        <h3 className="flex items-center gap-1.5 text-card-title font-semibold">
          <ShieldAlert size={15} strokeWidth={1.75} className="text-primary" /> Nạp BloodHound AD (JSON / ZIP)
        </h3>
        <FileDropzone
          label="BloodHound JSON hoặc ZIP"
          hint="Kéo thả hoặc chọn nhiều file users/groups/computers/gpos/ous/domains.json hoặc 1 file .zip"
          accept=".json,.zip,application/json,application/zip"
          multiple
          files={adFiles}
          onFiles={(incoming) => onAdFilesChange(mergeFiles(adFiles, incoming))}
          testId="ad-dropzone"
          inputTestId="ad-files-input"
          icon={<ShieldAlert size={16} strokeWidth={1.75} />}
        />
        {adFiles.length > 0 ? (
          <div data-testid="ad-file-list" className="space-y-1 rounded-md border border-subtle bg-canvas/60 p-2">
            <div className="flex items-center justify-between gap-2 text-badge text-muted">
              <span>{adFiles.length} file</span>
              <span className="tabular-nums" data-testid="ad-files-total-size">
                Tổng: {formatBytes(adTotalBytes)}
              </span>
            </div>
            <ul className="space-y-1">
              {adFiles.map((file, index) => (
                <li
                  key={`${file.name}-${file.size}-${file.lastModified}-${index}`}
                  data-testid={`ad-file-item-${index}`}
                  className="flex items-center gap-1.5 rounded bg-surface px-2 py-1 text-badge"
                >
                  <ShieldAlert size={12} strokeWidth={1.75} className="shrink-0 text-primary" />
                  <span className="min-w-0 flex-1 truncate font-mono" title={file.name}>
                    {file.name}
                  </span>
                  <span className="shrink-0 tabular-nums text-muted">{formatBytes(file.size)}</span>
                  <button
                    type="button"
                    aria-label={`Bỏ ${file.name}`}
                    data-testid={`ad-file-remove-${index}`}
                    onClick={() => onAdFilesChange(adFiles.filter((_, itemIndex) => itemIndex !== index))}
                    className="shrink-0 rounded p-0.5 text-muted hover:bg-canvas hover:text-danger focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                  >
                    <X size={12} strokeWidth={1.75} />
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        <Button
          variant="primary"
          size="sm"
          data-testid="ad-ingest-button"
          loading={busy === "ad"}
          disabled={adFiles.length === 0}
          onClick={onIngestAd}
          icon={<Upload size={14} strokeWidth={1.75} />}
        >
          Chạy Ingest AD
        </Button>
        {adSummary ? (
          <div data-testid="ingest-ad-summary" className="rounded-md border border-pass bg-pass-tint px-3 py-2 text-body">
            <p className="font-semibold">
              {adSummary.principals.total} principal · {adSummary.relations.total} quan hệ · {adSummary.tier0} Tier-0
            </p>
            <p className="mt-0.5 text-muted">
              +{adSummary.principals.created} principal mới, {adSummary.principals.updated} cập nhật · {adSummary.linked_assets} asset liên kết · {adSummary.skipped_relations} quan hệ bỏ qua
            </p>
          </div>
        ) : null}
      </section>

      {enableCloudIac ? (
      <section className="space-y-2 rounded-[10px] border border-subtle p-3">
        <h3 className="flex items-center gap-1.5 text-card-title font-semibold">
          <Cloud size={15} strokeWidth={1.75} className="text-primary" /> Nạp Terraform JSON (terraform show -json / ZIP)
        </h3>
        <FileDropzone
          label="Terraform Plan/State JSON hoặc ZIP"
          hint="Kéo thả hoặc chọn nhiều file .json / .zip (terraform show -json, plan/state, companion files)"
          accept=".json,.zip,application/json,application/zip"
          multiple
          files={cloudFiles}
          onFiles={(incoming) => onCloudFilesChange(mergeFiles(cloudFiles, incoming))}
          testId="cloud-dropzone"
          inputTestId="cloud-files-input"
          icon={<Cloud size={16} strokeWidth={1.75} />}
        />
        {cloudFiles.length > 0 ? (
          <div data-testid="cloud-file-list" className="space-y-1 rounded-md border border-subtle bg-canvas/60 p-2">
            <div className="flex items-center justify-between gap-2 text-badge text-muted">
              <span>{cloudFiles.length} file</span>
              <span className="tabular-nums" data-testid="cloud-files-total-size">
                Tổng: {formatBytes(cloudTotalBytes)}
              </span>
            </div>
            <ul className="space-y-1">
              {cloudFiles.map((file, index) => (
                <li
                  key={`${file.name}-${file.size}-${file.lastModified}-${index}`}
                  data-testid={`cloud-file-item-${index}`}
                  className="flex items-center gap-1.5 rounded bg-surface px-2 py-1 text-badge"
                >
                  <Cloud size={12} strokeWidth={1.75} className="shrink-0 text-primary" />
                  <span className="min-w-0 flex-1 truncate font-mono" title={file.name}>
                    {file.name}
                  </span>
                  <span className="shrink-0 tabular-nums text-muted">{formatBytes(file.size)}</span>
                  <button
                    type="button"
                    aria-label={`Bỏ ${file.name}`}
                    data-testid={`cloud-file-remove-${index}`}
                    onClick={() => onCloudFilesChange(cloudFiles.filter((_, itemIndex) => itemIndex !== index))}
                    className="shrink-0 rounded p-0.5 text-muted hover:bg-canvas hover:text-danger focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                  >
                    <X size={12} strokeWidth={1.75} />
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        <Button
          variant="primary"
          size="sm"
          data-testid="cloud-ingest-button"
          loading={busy === "cloud"}
          disabled={cloudFiles.length === 0}
          onClick={onIngestCloud}
          icon={<Upload size={14} strokeWidth={1.75} />}
        >
          Chạy Ingest Cloud
        </Button>
        {cloudSummary ? (
          <div data-testid="ingest-cloud-summary" className="rounded-md border border-pass bg-pass-tint px-3 py-2 text-body">
            <p className="font-semibold">
              {cloudSummary.resources.total} tài nguyên · {cloudSummary.relations.total} quan hệ · {cloudSummary.crown_jewels} crown jewels
            </p>
            <p className="mt-0.5 text-muted">
              +{cloudSummary.resources.created} mới, {cloudSummary.resources.updated} cập nhật · {cloudSummary.public} public ·{" "}
              {cloudSummary.linked_assets} asset liên kết · {cloudSummary.merged_companions} companion gộp ·{" "}
              {cloudSummary.secret_fields} secret field ẩn · {cloudSummary.skipped_relations} quan hệ bỏ qua
            </p>
          </div>
        ) : null}
      </section>
      ) : null}


      <section className="space-y-2 rounded-[10px] border border-subtle p-3">
        <h3 className="flex items-center gap-1.5 text-card-title font-semibold">
          <Network size={15} strokeWidth={1.75} className="text-primary" /> Nạp cấu hình LAN/WAN (Cisco / FortiGate / YAML / CSV / ZIP)
        </h3>
        <FileDropzone
          label="Cisco IOS/NX-OS/ASA, FortiGate, YAML/JSON, CSV hoặc ZIP"
          hint="Kéo thả hoặc chọn nhiều file .cfg / .conf / .txt / .yaml / .yml / .json / .csv / .zip"
          accept=".cfg,.conf,.txt,.yaml,.yml,.json,.csv,.zip,text/plain,application/json,application/yaml,application/zip,text/csv"
          multiple
          files={networkFiles}
          onFiles={(incoming) => onNetworkFilesChange(mergeFiles(networkFiles, incoming))}
          testId="network-dropzone"
          inputTestId="network-files-input"
          icon={<Network size={16} strokeWidth={1.75} />}
        />
        {networkFiles.length > 0 ? (
          <div data-testid="network-file-list" className="space-y-1 rounded-md border border-subtle bg-canvas/60 p-2">
            <div className="flex items-center justify-between gap-2 text-badge text-muted">
              <span>{networkFiles.length} file</span>
              <span className="tabular-nums" data-testid="network-files-total-size">
                Tổng: {formatBytes(networkTotalBytes)}
              </span>
            </div>
            <ul className="space-y-1">
              {networkFiles.map((file, index) => (
                <li
                  key={`${file.name}-${file.size}-${file.lastModified}-${index}`}
                  data-testid={`network-file-item-${index}`}
                  className="flex items-center gap-1.5 rounded bg-surface px-2 py-1 text-badge"
                >
                  <Network size={12} strokeWidth={1.75} className="shrink-0 text-primary" />
                  <span className="min-w-0 flex-1 truncate font-mono" title={file.name}>
                    {file.name}
                  </span>
                  <span className="shrink-0 tabular-nums text-muted">{formatBytes(file.size)}</span>
                  <button
                    type="button"
                    aria-label={`Bỏ ${file.name}`}
                    data-testid={`network-file-remove-${index}`}
                    onClick={() => onNetworkFilesChange(networkFiles.filter((_, itemIndex) => itemIndex !== index))}
                    className="shrink-0 rounded p-0.5 text-muted hover:bg-canvas hover:text-danger focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                  >
                    <X size={12} strokeWidth={1.75} />
                  </button>
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        <Button
          variant="primary"
          size="sm"
          data-testid="network-ingest-button"
          loading={busy === "network"}
          disabled={networkFiles.length === 0}
          onClick={onIngestNetwork}
          icon={<Upload size={14} strokeWidth={1.75} />}
        >
          Chạy Ingest Network
        </Button>
        {networkSummary ? (
          <div data-testid="ingest-network-summary" className="rounded-md border border-pass bg-pass-tint px-3 py-2 text-body">
            <p className="font-semibold">
              {networkSummary.nodes.total} node · {networkSummary.links.total} link · {networkSummary.crown_jewels} crown jewels
            </p>
            <p className="mt-0.5 text-muted">
              +{networkSummary.nodes.created} mới, {networkSummary.nodes.updated} cập nhật ·{" "}
              {networkSummary.linked_assets} asset liên kết · {networkSummary.secret_fields} secret field ẩn ·{" "}
              {networkSummary.skipped_links} link bỏ qua
            </p>
          </div>
        ) : null}
      </section>

      <section className="space-y-2 rounded-[10px] border border-subtle p-3">
        <h3 className="flex items-center gap-1.5 text-card-title font-semibold">
          <FileText size={15} strokeWidth={1.75} className="text-primary" /> Architecture YAML
        </h3>
        <p className="text-badge text-muted">Nạp/xuất registry assets, people_actor và flows; tự dựng lại sơ đồ Draw.io.</p>
        <div className="flex flex-wrap gap-1.5">
          <Button
            variant="primary"
            size="sm"
            data-testid="yaml-inspector-import"
            loading={busy === "yaml-import"}
            onClick={onImportYaml}
            icon={<Upload size={14} strokeWidth={1.75} />}
          >
            Nạp YAML
          </Button>
          <Button
            variant="secondary"
            size="sm"
            data-testid="yaml-inspector-export"
            loading={busy === "yaml-export"}
            onClick={onExportYaml}
            icon={<Download size={14} strokeWidth={1.75} />}
          >
            Xuất YAML
          </Button>
          <Button
            variant="secondary"
            size="sm"
            data-testid="yaml-inspector-template"
            loading={busy === "yaml-template"}
            onClick={onDownloadTemplate}
            icon={<FileText size={14} strokeWidth={1.75} />}
          >
            Tải mẫu
          </Button>
        </div>
      </section>
    </div>
  );
}
