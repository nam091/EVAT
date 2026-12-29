import { Badge, type BadgeTone } from "./ui";

const STATUS_TONE: Record<string, BadgeTone> = {
  OPEN: "primary",
  IN_PROGRESS: "medium",
  READY_FOR_RETEST: "pass",
  NEEDS_CHECK: "medium",
  CLOSED: "pass",
  SUPPRESSED_BY_VEX: "vex",
  PENDING_DECOMMISSION: "medium",
  OBSOLETE: "low",
  MITIGATED: "pass",
  RESOLVED: "pass",
};

const STATUS_LABEL: Record<string, string> = {
  OPEN: "Mở",
  IN_PROGRESS: "Đang xử lý",
  READY_FOR_RETEST: "Chờ kiểm tra lại",
  NEEDS_CHECK: "Cần kiểm tra",
  CLOSED: "Đã xử lý",
  SUPPRESSED_BY_VEX: "Đã lọc VEX",
  PENDING_DECOMMISSION: "Sắp ngừng dùng",
  OBSOLETE: "Legacy",
  MITIGATED: "Đã xử lý",
  RESOLVED: "Đã xử lý",
};

export function statusLabel(status: string): string {
  return STATUS_LABEL[status] ?? status;
}

export function StatusBadge({ status }: { status: string }) {
  return (
    <Badge tone={STATUS_TONE[status] ?? "neutral"} title={status}>
      {statusLabel(status)}
    </Badge>
  );
}
