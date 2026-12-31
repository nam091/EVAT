import { useEffect, useRef, useState, type ReactNode } from "react";
import { ChevronDown, Download } from "lucide-react";
import { cn } from "../../components/ui/cn";

export interface ExportMenuItem {
  key: string;
  label: string;
  icon?: ReactNode;
  hint?: string;
  onClick: () => void;
  disabled?: boolean;
  testId?: string;
  dividerBefore?: boolean;
}

export function ExportMenu({
  items,
  disabled = false,
  label = "Xuất dữ liệu",
  testId = "export-menu-button",
  className,
}: {
  items: ExportMenuItem[];
  disabled?: boolean;
  label?: string;
  testId?: string;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const [state, setState] = useState<"closed" | "open">("closed");
  const rootRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) {
      setState("closed");
      return;
    }
    const frame = window.requestAnimationFrame(() => setState("open"));
    const onPointer = (event: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) setOpen(false);
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onPointer);
    document.addEventListener("keydown", onKey);
    return () => {
      window.cancelAnimationFrame(frame);
      document.removeEventListener("mousedown", onPointer);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  return (
    <div ref={rootRef} className={cn("relative", className)}>
      <button
        type="button"
        disabled={disabled}
        aria-haspopup="menu"
        aria-expanded={open}
        data-testid={testId}
        onClick={() => setOpen((value) => !value)}
        className="inline-flex h-[32px] items-center gap-1.5 rounded-lg border border-subtle bg-surface px-2.5 text-xs font-medium text-ink transition-colors hover:border-primary/50 hover:bg-primary/5 disabled:cursor-not-allowed disabled:opacity-50"
      >
        <Download className="h-3.5 w-3.5 text-muted" aria-hidden />
        {label}
        <ChevronDown className={cn("h-3.5 w-3.5 text-muted transition-transform", open && "rotate-180")} aria-hidden />
      </button>
      {open ? (
        <div
          role="menu"
          data-state={state}
          data-testid="export-menu"
          className="dropdown-panel absolute right-0 z-40 mt-1 min-w-[230px] overflow-hidden rounded-lg border border-subtle bg-surface p-1 shadow-xl"
        >
          {items.map((item) => (
            <div key={item.key}>
              {item.dividerBefore ? <div className="my-1 h-px bg-subtle" /> : null}
              <button
                type="button"
                role="menuitem"
                disabled={item.disabled}
                data-testid={item.testId}
                onClick={() => {
                  setOpen(false);
                  item.onClick();
                }}
                className="flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-[13px] text-ink transition-colors hover:bg-primary/5 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {item.icon ? <span className="shrink-0 text-muted">{item.icon}</span> : null}
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{item.label}</span>
                  {item.hint ? <span className="block text-[11px] text-muted">{item.hint}</span> : null}
                </span>
              </button>
            </div>
          ))}
        </div>
      ) : null}
    </div>
  );
}
