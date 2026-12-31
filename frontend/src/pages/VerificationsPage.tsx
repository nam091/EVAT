import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { FileJson2, FileSpreadsheet, FileUp, FilterX, GitCompareArrows, RefreshCw, Search, ShieldAlert, Workflow } from "lucide-react";
import { api, errorMessage } from "../lib/api";
import { CONTROL_LABELS, DOMAIN_LABELS, EXPOSURE_LABELS, SEVERITY_LABELS, STRIDE_LABELS, STRIDE_NAMES_VI, VERIFICATION_STATUS_LABELS } from "../lib/format";
import type { FindingView, Project, VerificationStatus, VerificationSummary } from "../lib/types";
import { canWriteProject, useAuthStore } from "../stores/auth";
import { toast } from "../stores/toast";
import { KpiLayers } from "../components/KpiLayers";
import { Badge, Button, Card, EmptyState, ErrorBanner, InfoNote, LoadingBlock, MoreMenu, PageHeader, Select, SeverityBadge, VerificationBadge } from "../components/ui";
import { VerificationDrawer } from "../components/VerificationDrawer";
import { ExportMenu } from "../features/export";
import { BulkVerifyBar } from "../features/bulk-verify";

export function VerificationsPage({ project }: { project: Project }) {
  const user = useAuthStore((s) => s.user);
  const canWrite = canWriteProject(user);
  const [findings, setFindings] = useState<FindingView[]>([]);
  const [summary, setSummary] = useState<VerificationSummary | null>(null);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [domain, setDomain] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [selectedRef, setSelectedRef] = useState<string | null>(null);
  const [selectedRefs, setSelectedRefs] = useState<Set<string>>(new Set());
  const [exporting, setExporting] = useState<"json" | "xlsx" | "drawio" | "retest" | null>(null);
  const [importing, setImporting] = useState(false);
  const importInputRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.findings.list(project.id, { include_inactive: false });
      setFindings(res.findings);
      setSummary(res.summary);
      setTotal(res.total);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [project.id]);

  useEffect(() => {
    void load();
  }, [load]);

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    return findings.filter((f) => {
      if (domain && f.source_domain !== domain) return false;
      if (statusFilter && f.verification_status !== statusFilter) return false;
      if (severityFilter && f.severity !== severityFilter) return false;
      if (term) {
        const haystack = [f.vuln_id, f.cve, f.title, f.asset_name, f.description].filter(Boolean).join(" ").toLowerCase();
        if (!haystack.includes(term)) return false;
      }
      return true;
    });
  }, [findings, search, domain, statusFilter, severityFilter]);

  const hasActiveFilters = Boolean(search || domain || statusFilter || severityFilter);
  const clearFilters = () => {
    setSearch("");
    setDomain("");
    setStatusFilter("");
    setSeverityFilter("");
  };

  const selected = selectedRef ? findings.find((f) => f.finding_ref_id === selectedRef) ?? null : null;
  const selectedFindings = useMemo(() => findings.filter((f) => selectedRefs.has(f.finding_ref_id)), [findings, selectedRefs]);
  const canBulk = canWrite && project.status !== "FINALIZED";
  const allFilteredSelected = filtered.length > 0 && filtered.every((f) => selectedRefs.has(f.finding_ref_id));

  const toggleRef = (ref: string) => {
    setSelectedRefs((prev) => {
      const next = new Set(prev);
      if (next.has(ref)) next.delete(ref);
      else next.add(ref);
      return next;
    });
  };

  const toggleAllFiltered = () => {
    setSelectedRefs((prev) => {
      const next = new Set(prev);
      if (allFilteredSelected) {
        for (const finding of filtered) next.delete(finding.finding_ref_id);
      } else {
        for (const finding of filtered) next.add(finding.finding_ref_id);
      }
      return next;
    });
  };

  const exportFile = async (kind: "json" | "xlsx" | "drawio" | "retest") => {
    setExporting(kind);
    try {
      if (kind === "json") await api.overview.exportFindingsJson(project.id, `evat-${project.code}-findings.json`);
      else if (kind === "xlsx") await api.overview.exportFindingsXlsx(project.id, `evat-${project.code}-findings.xlsx`);
      else if (kind === "retest") {
        const snaps = (await api.overview.snapshots(project.id)).snapshots;
        const baseline = snaps.find((item) => item.kind === "BASELINE") ?? snaps[0];
        if (!baseline) {
          toast.error("Chưa có snapshot baseline", "Tạo snapshot BASELINE trước khi xuất Excel đối chiếu Retest.");
          return;
        }
        const filename = `evat-${project.code}-retest-diff.xlsx`;
        await api.overview.exportRetestDiffXlsx(project.id, filename, baseline.id);
        toast.success("Đã xuất Excel đối chiếu Retest", filename);
        return;
      } else await api.overview.exportDrawio(project.id, `evat-${project.code}-diagram.drawio`);
      toast.success("Đã xuất báo cáo", `Tệp evat-${project.code}-${kind === "drawio" ? "diagram.drawio" : `findings.${kind}`}`);
    } catch (err) {
      toast.error("Không xuất được báo cáo", errorMessage(err));
    } finally {
      setExporting(null);
    }
  };

  const importExcel = async (file: File) => {
    setImporting(true);
    try {
      const res = await api.findings.importExcel(project.id, file);
      toast.success(
        "Đã nhập Excel xác minh",
        `${res.updated_count} dòng cập nhật · ${res.unchanged_count} dòng không đổi`,
      );
      await load();
    } catch (err) {
      toast.error("Không nhập được Excel xác minh", errorMessage(err));
    } finally {
      setImporting(false);
      if (importInputRef.current) importInputRef.current.value = "";
    }
  };

  const exportItems = [
    {
      key: "json",
      label: "JSON chuẩn hóa",
      hint: "findings.json",
      icon: <FileJson2 className="h-3.5 w-3.5" />,
      testId: "export-json",
      onClick: () => void exportFile("json"),
      disabled: exporting !== null,
    },
    {
      key: "xlsx",
      label: "Excel 3 lớp (.xlsx)",
      hint: "Tổng hợp, STRIDE, TCVN, đường tấn công",
      icon: <FileSpreadsheet className="h-3.5 w-3.5" />,
      testId: "export-xlsx",
      onClick: () => void exportFile("xlsx"),
      disabled: exporting !== null,
    },
    {
      key: "drawio",
      label: "Sơ đồ Draw.io",
      hint: "diagram.drawio",
      icon: <Workflow className="h-3.5 w-3.5" />,
      testId: "export-drawio",
      onClick: () => void exportFile("drawio"),
      disabled: exporting !== null,
    },
    {
      key: "retest",
      label: "Excel đối chiếu Retest",
      hint: "retest-diff.xlsx",
      icon: <GitCompareArrows className="h-3.5 w-3.5" />,
      testId: "export-retest-diff",
      onClick: () => void exportFile("retest"),
      disabled: exporting !== null,
      dividerBefore: true,
    },
  ];

  return (
    <div>
      <PageHeader
        title="Xác minh &amp; Tồn dư"
        meta={
          <>
            <span className="text-[11px] text-muted">
              Dự án: <strong className="text-ink">{project.name}</strong> · {project.code}
            </span>
          </>
        }
        actions={
          <>
            <input
              ref={importInputRef}
              type="file"
              accept=".xlsx"
              className="hidden"
              data-testid="verifications-import-excel-input"
              onChange={(event) => {
                const file = event.target.files?.[0];
                if (file) void importExcel(file);
              }}
            />
            <Button variant="secondary" size="sm" icon={<RefreshCw className="h-3.5 w-3.5" />} onClick={() => void load()} disabled={loading}>
              Tải lại
            </Button>
            <ExportMenu items={exportItems} disabled={exporting !== null} />
            <MoreMenu
              items={[
                {
                  label: "Nhập Excel xác minh (.xlsx)",
                  icon: <FileUp className="h-3.5 w-3.5" />,
                  hint: "Điền từ file Excel xuất của EVAT, giữ cột ẩn finding_ref_id",
                  onClick: () => importInputRef.current?.click(),
                  disabled: importing || !canWrite || project.status === "FINALIZED",
                  testId: "verifications-import-excel-menu",
                },
              ]}
              testId="verifications-more-menu"
              buttonClassName="!h-[32px] !w-[32px]"
            />
          </>
        }
      />

      {!canWrite ? (
        <InfoNote className="mb-4">Vai trò DEV_INFRA chỉ được xem danh sách phát hiện và kết quả xác minh — không thể ghi nhận hay xóa xác minh.</InfoNote>
      ) : null}
      {project.status === "FINALIZED" ? (
        <InfoNote tone="warning" className="mb-4">
          Dự án đã <strong>FINALIZED</strong> — dữ liệu xác minh được khóa append-only, chỉ có thể xem và xuất báo cáo.
        </InfoNote>
      ) : null}

      {error ? (
        <ErrorBanner title="Không tải được danh sách phát hiện" message={error} action={<Button size="sm" onClick={() => void load()}>Thử lại</Button>} />
      ) : loading && findings.length === 0 ? (
        <LoadingBlock label="Đang tải phát hiện và tồn dư…" />
      ) : summary ? (
        <>
          <KpiLayers summary={summary} />

          <Card className="mt-4">
            <div className="flex flex-wrap items-center gap-2 border-b border-subtle px-4 py-3">
              <div className="relative min-w-[220px] flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" aria-hidden />
                <input
                  className="evat-input pl-8"
                  placeholder="Tìm theo CVE, tiêu đề, tài sản…"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  data-testid="findings-search"
                  aria-label="Tìm phát hiện"
                />
              </div>
              <Select aria-label="Lọc theo nguồn" className="w-[168px]" value={domain} onChange={(e) => setDomain(e.target.value)} data-testid="findings-filter-domain">
                <option value="">Tất cả nguồn</option>
                <option value="VA">Lỗ hổng VA</option>
                <option value="K8S">Kubernetes</option>
                <option value="NETWORK">Mạng</option>
                <option value="AD">Active Directory</option>
                <option value="HOST_AUDIT">Kiểm tra cấu hình host</option>
              </Select>
              <Select aria-label="Lọc theo trạng thái xác minh" className="w-[210px]" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} data-testid="findings-filter-status">
                <option value="">Mọi trạng thái xác minh</option>
                {(Object.keys(VERIFICATION_STATUS_LABELS) as VerificationStatus[]).map((status) => (
                  <option key={status} value={status}>
                    {VERIFICATION_STATUS_LABELS[status]}
                  </option>
                ))}
              </Select>
              <Select aria-label="Lọc theo mức gốc" className="w-[160px]" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} data-testid="findings-filter-severity">
                <option value="">Mọi mức gốc</option>
                {(["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const).map((sev) => (
                  <option key={sev} value={sev}>
                    {SEVERITY_LABELS[sev]}
                  </option>
                ))}
              </Select>
              {hasActiveFilters ? (
                <Button variant="ghost" size="sm" icon={<FilterX className="h-3.5 w-3.5" />} onClick={clearFilters}>
                  Xóa bộ lọc
                </Button>
              ) : null}
              <span className="ml-auto text-[11px] text-muted" data-testid="findings-count">
                Hiển thị <strong className="text-ink">{filtered.length}</strong> / {total} phát hiện
              </span>
            </div>

            {filtered.length === 0 ? (
              <div className="p-4">
                <EmptyState
                  title={findings.length === 0 ? "Chưa có phát hiện nào" : "Không có phát hiện khớp bộ lọc"}
                  description={
                    findings.length === 0
                      ? "Hãy quay lại trang Dự án & Nạp dữ liệu để nạp tệp Nessus, Kubernetes, mạng hoặc AD."
                      : "Thử nới lỏng hoặc xóa bộ lọc để xem thêm phát hiện."
                  }
                  action={hasActiveFilters ? <Button size="sm" onClick={clearFilters}>Xóa bộ lọc</Button> : undefined}
                />
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="evat-table motion-table" data-testid="findings-table">
                  <thead>
                    <tr>
                      {canBulk ? (
                        <th className="w-8">
                          <input
                            type="checkbox"
                            checked={allFilteredSelected}
                            onChange={toggleAllFiltered}
                            onClick={(event) => event.stopPropagation()}
                            aria-label="Chọn tất cả phát hiện đang hiển thị"
                            data-testid="findings-select-all"
                            className="h-3.5 w-3.5 accent-[var(--primary)]"
                          />
                        </th>
                      ) : null}
                      <th>Phát hiện</th>
                      <th>Tài sản</th>
                      <th>Mức gốc</th>
                      <th>Xác minh</th>
                      <th>Tồn dư</th>
                      <th className="text-right">Hành động</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((finding) => (
                      <tr
                        key={finding.finding_ref_id}
                        data-finding-ref={finding.finding_ref_id}
                        data-domain={finding.source_domain}
                        data-selected={selectedRefs.has(finding.finding_ref_id) ? "true" : "false"}
                        className={selectedRefs.has(finding.finding_ref_id) ? "cursor-pointer bg-primary/5" : "cursor-pointer"}
                        onClick={() => setSelectedRef(finding.finding_ref_id)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") setSelectedRef(finding.finding_ref_id);
                        }}
                        tabIndex={0}
                      >
                        {canBulk ? (
                          <td onClick={(event) => event.stopPropagation()}>
                            <input
                              type="checkbox"
                              checked={selectedRefs.has(finding.finding_ref_id)}
                              onChange={() => toggleRef(finding.finding_ref_id)}
                              aria-label={`Chọn phát hiện ${finding.title}`}
                              data-testid={`finding-checkbox-${finding.finding_ref_id}`}
                              className="h-3.5 w-3.5 accent-[var(--primary)]"
                            />
                          </td>
                        ) : null}
                        <td className="max-w-[430px]">
                          <p className="font-medium text-ink">{finding.title}</p>
                          <div className="mt-1 flex flex-wrap items-center gap-1.5">
                            {finding.cve ? <span className="rounded bg-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-primary">{finding.cve}</span> : null}
                            <span className="font-mono text-[10px] text-muted">{finding.vuln_id}</span>
                            <Badge tone="neutral">{DOMAIN_LABELS[finding.source_domain] ?? finding.source_domain}</Badge>
                            {finding.stride_labels.slice(0, 3).map((label) => (
                              <span key={label} className="rounded border border-subtle bg-canvas px-1 text-[10px] font-semibold text-muted" title={`${STRIDE_LABELS[label]} — ${STRIDE_NAMES_VI[label]}`}>
                                {label}
                              </span>
                            ))}
                            {finding.lateral_movement_warning ? (
                              <span title="Cảnh báo di chuyển ngang từ cờ cấu trúc" className="inline-flex items-center gap-0.5 text-[10px] font-semibold text-warn">
                                <ShieldAlert className="h-3 w-3" aria-hidden />
                                Lateral
                              </span>
                            ) : null}
                          </div>
                        </td>
                        <td className="max-w-[180px]">
                          <p className="truncate text-xs font-medium text-ink" title={finding.asset_name}>
                            {finding.asset_name}
                          </p>
                          {finding.port ? (
                            <p className="mt-0.5 font-mono text-[10px] text-muted">
                              {finding.protocol ? `${finding.protocol}/` : ""}
                              {finding.port}
                            </p>
                          ) : null}
                        </td>
                        <td>
                          <SeverityBadge severity={finding.original_severity} />
                        </td>
                        <td>
                          <VerificationBadge status={finding.verification_status} />
                          {finding.verification?.compensating_control_type ? (
                            <p className="mt-1 max-w-[150px] text-[10px] leading-snug text-muted">{CONTROL_LABELS[finding.verification.compensating_control_type]}</p>
                          ) : null}
                        </td>
                        <td>
                          <SeverityBadge severity={finding.residual_severity} />
                          <p className="mt-1 text-[10px] text-muted">{EXPOSURE_LABELS[finding.effective_exposure]}</p>
                        </td>
                        <td className="text-right">
                          <Button
                            variant={finding.verification ? "secondary" : "primary"}
                            size="sm"
                            onClick={(e) => {
                              e.stopPropagation();
                              setSelectedRef(finding.finding_ref_id);
                            }}
                          >
                            {canWrite && project.status !== "FINALIZED" ? (finding.verification ? "Sửa" : "Xác minh") : "Xem"}
                          </Button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      ) : null}

      {selected ? (
        <VerificationDrawer
          key={selected.finding_ref_id}
          project={project}
          finding={selected}
          canWrite={canWrite}
          onClose={() => setSelectedRef(null)}
          onSaved={async () => {
            await load();
          }}
        />
      ) : null}

      {canBulk && selectedFindings.length > 0 ? (
        <BulkVerifyBar
          project={project}
          selected={selectedFindings}
          allFiltered={filtered}
          canWrite={canWrite}
          onSelectRefs={(refs) => setSelectedRefs(new Set(refs))}
          onClear={() => setSelectedRefs(new Set())}
          onDone={async () => {
            await load();
          }}
        />
      ) : null}
    </div>
  );
}
