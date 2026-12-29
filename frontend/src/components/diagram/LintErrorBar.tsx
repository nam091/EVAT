import { ShieldAlert, X } from "lucide-react";

import type { LintError, LintResult } from "../../lib/types";

export function LintErrorBar({ result, onClose }: { result: LintResult; onClose: () => void }) {
  return (
    <div data-testid="lint-result" className="shrink-0 border-b border-danger bg-danger-tint px-3 py-2 text-body">
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-center gap-2 font-semibold text-danger">
          <ShieldAlert size={15} strokeWidth={1.75} />
          Lint thất bại — {result.errors.length} lỗi
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Ẩn lỗi Lint"
          className="rounded p-0.5 text-muted hover:bg-surface hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          <X size={14} strokeWidth={1.75} />
        </button>
      </div>
      {result.errors.length > 0 ? (
        <ul className="mt-1.5 max-h-28 space-y-1 overflow-y-auto">
          {result.errors.map((err: LintError, index: number) => (
            <li key={`${err.code}-${index}`} className="flex flex-wrap items-baseline gap-2">
              <span
                data-testid="lint-error-code"
                className="rounded bg-surface px-1.5 py-0.5 font-mono text-[11px] font-semibold text-danger"
              >
                {err.code}
              </span>
              <span>{err.message}</span>
              {err.cell_id ? <span className="font-mono text-[11px] text-muted">cell={err.cell_id}</span> : null}
            </li>
          ))}
        </ul>
      ) : null}
      {result.warnings.length > 0 ? (
        <ul className="mt-1.5 max-h-20 space-y-0.5 overflow-y-auto text-badge text-muted">
          {result.warnings.slice(0, 8).map((warning, index) => (
            <li key={index} className="font-mono">
              {warning}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}
