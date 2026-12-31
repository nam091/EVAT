import type { ButtonHTMLAttributes, ReactNode } from "react";
import { Loader2 } from "lucide-react";
import { cn } from "./cn";

type Variant = "primary" | "secondary" | "ghost" | "danger" | "subtle";
type Size = "sm" | "md" | "icon";

interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  loading?: boolean;
  icon?: ReactNode;
}

const variantClasses: Record<Variant, string> = {
  primary:
    "bg-primary text-primary-fg hover:bg-primary-hover shadow-sm border border-transparent disabled:opacity-50",
  secondary:
    "bg-surface text-ink border border-subtle hover:border-primary/50 hover:bg-primary/5 disabled:opacity-50",
  ghost: "bg-transparent text-muted hover:text-ink hover:bg-primary/5 border border-transparent disabled:opacity-50",
  danger: "bg-danger/10 text-danger border border-danger/30 hover:bg-danger/15 disabled:opacity-50",
  subtle: "bg-canvas text-ink border border-subtle hover:bg-primary/5 disabled:opacity-50",
};

const sizeClasses: Record<Size, string> = {
  sm: "h-[32px] px-3 text-xs gap-1.5 rounded-md",
  md: "h-[36px] px-3.5 text-[13px] gap-2 rounded-lg",
  icon: "h-[32px] w-[32px] text-sm rounded-lg justify-center",
};

export function Button({ variant = "secondary", size = "md", loading = false, icon, className, children, disabled, ...rest }: ButtonProps) {
  return (
    <button
      type="button"
      className={cn(
        "evat-btn inline-flex items-center justify-center font-medium transition-colors duration-150 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary disabled:cursor-not-allowed whitespace-nowrap",
        variantClasses[variant],
        sizeClasses[size],
        className,
      )}
      disabled={disabled || loading}
      {...rest}
    >
      {loading ? <Loader2 className="h-4 w-4 animate-spin" aria-hidden /> : icon}
      {children}
    </button>
  );
}
