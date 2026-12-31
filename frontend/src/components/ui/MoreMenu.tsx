import { useEffect, useRef, useState, type ReactNode } from "react";
import { MoreHorizontal } from "lucide-react";
import { cn } from "./cn";

export interface MenuItem {
  label: string;
  icon?: ReactNode;
  onClick: () => void;
  danger?: boolean;
  disabled?: boolean;
  hint?: string;
  dividerBefore?: boolean;
  testId?: string;
}

interface MoreMenuProps {
  items: MenuItem[];
  label?: string;
  align?: "left" | "right";
  className?: string;
  buttonClassName?: string;
  testId?: string;
}

export function MoreMenu({ items, label = "Thao tác khác", align = "right", className, buttonClassName, testId }: MoreMenuProps) {
  const [open, setOpen] = useState(false);
  const [state, setState] = useState<"closed" | "open">("closed");
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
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
      setState("closed");
    };
  }, [open]);

  return (
    <div ref={rootRef} className={cn("relative", className)}>
      <button
        type="button"
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={open}
        data-testid={testId}
        onClick={() => setOpen((v) => !v)}
        className={cn(
          "inline-flex h-[32px] w-[32px] items-center justify-center rounded-lg border border-subtle bg-surface text-muted transition-colors hover:border-primary/50 hover:bg-primary/5 hover:text-ink",
          buttonClassName,
        )}
      >
        <MoreHorizontal className="h-4 w-4" />
      </button>
      {open ? (
        <div
          role="menu"
          data-state={state}
          className={cn(
            "dropdown-panel absolute z-40 mt-1 min-w-[220px] overflow-hidden rounded-lg border border-subtle bg-surface p-1 shadow-xl",
            align === "right" ? "right-0" : "left-0",
          )}
        >
          {items.map((item, index) => (
            <div key={`${item.label}-${index}`}>
              {item.dividerBefore ? <div className="my-1 h-px bg-subtle" /> : null}
              <button
                type="button"
                role="menuitem"
                data-testid={item.testId}
                disabled={item.disabled}
                onClick={() => {
                  setOpen(false);
                  item.onClick();
                }}
                className={cn(
                  "flex w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-left text-[13px] transition-colors disabled:cursor-not-allowed disabled:opacity-45",
                  item.danger ? "text-danger hover:bg-danger/10" : "text-ink hover:bg-primary/5",
                )}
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
