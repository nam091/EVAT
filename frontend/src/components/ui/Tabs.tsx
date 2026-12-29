import type { ReactNode } from "react";

import { cn } from "./cn";

export interface TabItem {
  value: string;
  label: string;
  badge?: ReactNode;
  disabled?: boolean;
  testId?: string;
}

export interface TabsProps {
  items: TabItem[];
  value: string;
  onChange: (value: string) => void;
  className?: string;
}

export function Tabs({ items, value, onChange, className }: TabsProps) {
  return (
    <div role="tablist" className={cn("flex flex-wrap items-center gap-1 border-b border-subtle", className)}>
      {items.map((item) => {
        const active = item.value === value;
        return (
          <button
            key={item.value}
            type="button"
            role="tab"
            data-testid={item.testId}
            aria-selected={active}
            disabled={item.disabled}
            onClick={() => onChange(item.value)}
            className={cn(
              "flex items-center gap-1.5 border-b-2 px-3 py-2 text-body font-medium transition-colors",
              "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary",
              active ? "border-primary text-primary" : "border-transparent text-muted hover:text-ink",
              item.disabled && "cursor-not-allowed opacity-50",
            )}
          >
            {item.label}
            {item.badge != null ? (
              <span className="rounded-md bg-canvas px-1.5 text-badge tabular-nums">{item.badge}</span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}
