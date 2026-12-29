import { Sparkles, X } from "lucide-react";

import { Button } from "../ui";

export interface DraftSuggestBarProps {
  assetsCount: number;
  flowsCount: number;
  onDraft: () => void;
  onDismiss: () => void;
}

export function DraftSuggestBar({ assetsCount, flowsCount, onDraft, onDismiss }: DraftSuggestBarProps) {
  return (
    <div
      data-testid="draft-suggest"
      className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-subtle bg-primary-soft/10 px-3 py-2 text-body"
    >
      <div className="flex min-w-0 items-center gap-2">
        <Sparkles size={15} strokeWidth={1.75} className="shrink-0 text-primary" />
        <span className="min-w-0">
          Đã có <b>{assetsCount}</b> assets, <b>{flowsCount}</b> flows — tự dựng nháp DFD theo Trust Boundary?
        </span>
      </div>
      <div className="flex items-center gap-1.5">
        <Button size="sm" variant="primary" data-testid="draft-suggest-button" onClick={onDraft}>
          Tự dựng nháp từ Assets/Flows
        </Button>
        <button
          type="button"
          aria-label="Ẩn gợi ý dựng nháp"
          onClick={onDismiss}
          className="rounded p-1 text-muted hover:bg-surface hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
        >
          <X size={14} strokeWidth={1.75} />
        </button>
      </div>
    </div>
  );
}
