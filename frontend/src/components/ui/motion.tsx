import { useEffect, useRef, useState, type ReactNode } from "react";
import { cn } from "./cn";

function reducedMotion(): boolean {
  try {
    return typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  } catch {
    return false;
  }
}

export function AnimatedNumber({
  value,
  decimals = 0,
  prefix = "",
  suffix = "",
  duration = 680,
  delay = 0,
  className,
  testId,
}: {
  value: number;
  decimals?: number;
  prefix?: string;
  suffix?: string;
  duration?: number;
  delay?: number;
  className?: string;
  testId?: string;
}) {
  const safeValue = Number.isFinite(value) ? value : 0;
  const [display, setDisplay] = useState(0);
  const currentRef = useRef(0);

  useEffect(() => {
    const from = currentRef.current;
    if (reducedMotion() || Math.abs(safeValue - from) < 0.0001) {
      currentRef.current = safeValue;
      setDisplay(safeValue);
      return;
    }
    let frame = 0;
    let timer = 0;
    const start = () => {
      const started = performance.now();
      const tick = (now: number) => {
        const progress = Math.min(1, (now - started) / duration);
        const eased = progress >= 1 ? 1 : 1 - Math.pow(2, -10 * progress);
        const next = from + (safeValue - from) * eased;
        setDisplay(next);
        if (progress < 1) {
          frame = window.requestAnimationFrame(tick);
        } else {
          currentRef.current = safeValue;
          setDisplay(safeValue);
        }
      };
      frame = window.requestAnimationFrame(tick);
    };
    if (delay > 0) timer = window.setTimeout(start, delay);
    else start();
    return () => {
      window.clearTimeout(timer);
      window.cancelAnimationFrame(frame);
    };
  }, [safeValue, duration, delay]);

  const text = decimals > 0 ? display.toFixed(decimals) : Math.round(display).toLocaleString("vi-VN");
  return (
    <span className={cn("tabular-nums", className)} data-testid={testId} data-animated-number="true">
      {prefix}
      {text}
      {suffix}
    </span>
  );
}

export interface SegmentedItem {
  id: string;
  label: ReactNode;
  testId?: string;
  disabled?: boolean;
}

export function SegmentedControl({
  items,
  active,
  onChange,
  variant = "modes",
  ariaLabel,
  className,
  testId,
}: {
  items: SegmentedItem[];
  active: string;
  onChange: (id: string) => void;
  variant?: "modes" | "tabs";
  ariaLabel?: string;
  className?: string;
  testId?: string;
}) {
  const activeIndex = Math.max(
    0,
    items.findIndex((item) => item.id === active),
  );
  const tabs = variant === "tabs";
  return (
    <div
      role={tabs ? "tablist" : "group"}
      aria-label={ariaLabel}
      data-testid={testId}
      className={cn(
        "relative grid items-center overflow-hidden rounded-lg border border-subtle bg-canvas/60 p-0.5",
        className,
      )}
      style={{ gridTemplateColumns: `repeat(${Math.max(1, items.length)}, minmax(0, 1fr))` }}
    >
      <span
        aria-hidden
        data-testid={testId ? `${testId}-indicator` : undefined}
        className="pointer-events-none absolute inset-y-0.5 left-0.5 rounded-md bg-primary shadow-sm transition-transform duration-[260ms] ease-[cubic-bezier(0.34,1.2,0.64,1)]"
        style={{
          width: `calc((100% - 4px) / ${Math.max(1, items.length)})`,
          transform: `translateX(${activeIndex * 100}%)`,
        }}
      />
      {items.map((item) => {
        const selected = item.id === active;
        return (
          <button
            key={item.id}
            type="button"
            role={tabs ? "tab" : undefined}
            aria-selected={tabs ? selected : undefined}
            aria-pressed={tabs ? undefined : selected}
            data-testid={item.testId}
            disabled={item.disabled}
            onClick={() => onChange(item.id)}
            className={cn(
              "relative z-10 inline-flex items-center justify-center gap-1.5 rounded-md font-medium transition-colors duration-[180ms] disabled:cursor-not-allowed disabled:opacity-60",
              tabs ? "h-8 px-3 text-[12.5px]" : "h-7 px-2 text-[11.5px]",
              selected ? "text-primary-fg" : "text-muted hover:text-ink",
            )}
          >
            {item.label}
          </button>
        );
      })}
    </div>
  );
}
