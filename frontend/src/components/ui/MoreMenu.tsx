import { useEffect, useRef, useState, type ReactNode } from "react";
import { Loader2, MoreHorizontal } from "lucide-react";

import { cn } from "./cn";
import { useAnimatedPresence } from "../../hooks/useAnimatedPresence";

export interface MoreMenuItem {
  key: string;
  label: string;
  icon?: ReactNode;
  onClick: () => void;
  testId?: string;
  disabled?: boolean;
  loading?: boolean;
  danger?: boolean;
}

export interface MoreMenuProps {
  items: MoreMenuItem[];
  testId?: string;
  panelTestId?: string;
  ariaLabel?: string;
  align?: "left" | "right";
  className?: string;
  buttonClassName?: string;
}

const ITEM_CLASS =
  "flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-body text-ink hover:bg-canvas disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary";

export function MoreMenu({
  items,
  testId = "more-menu",
  panelTestId,
  ariaLabel = "Tùy chọn khác",
  align = "right",
  className,
  buttonClassName,
}: MoreMenuProps) {
  const [open, setOpen] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const presence = useAnimatedPresence(open, { duration: 140, exitDuration: 140 });

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: MouseEvent) => {
      if (rootRef.current && !rootRef.current.contains(event.target as Node)) setOpen(false);
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  return (
    <div
      ref={rootRef}
      className={cn("relative inline-flex", className)}
      onClick={(event) => event.stopPropagation()}
    >
      <button
        type="button"
        data-testid={testId}
        aria-label={ariaLabel}
        title={ariaLabel}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((value) => !value)}
        className={cn(
          "inline-flex items-center justify-center rounded-md border border-subtle bg-surface p-1.5 text-muted transition-colors hover:border-primary hover:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary",
          buttonClassName,
        )}
      >
        <MoreHorizontal size={15} strokeWidth={1.75} />
      </button>
      {open || presence.mounted ? (
        <div
          role="menu"
          data-testid={panelTestId ?? `${testId}-panel`}
          data-state={presence.visible ? "open" : "closed"}
          className={cn(
            "dropdown-panel absolute top-full z-50 mt-1 w-56 rounded-md border border-subtle bg-surface p-1 shadow-lg",
            align === "right" ? "right-0" : "left-0",
          )}
        >
          {items.map((item) => (
            <button
              key={item.key}
              type="button"
              role="menuitem"
              data-testid={item.testId ?? `${testId}-${item.key}`}
              disabled={item.disabled || item.loading}
              onClick={() => {
                setOpen(false);
                item.onClick();
              }}
              className={cn(ITEM_CLASS, item.danger ? "text-danger hover:bg-danger-tint" : undefined)}
            >
              {item.loading ? <Loader2 size={14} strokeWidth={1.75} className="animate-spin" /> : item.icon}
              <span className="min-w-0 flex-1 truncate">{item.label}</span>
            </button>
          ))}
        </div>
      ) : null}
    </div>
  );
}
