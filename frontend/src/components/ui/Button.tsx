import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from "react";
import { Loader2 } from "lucide-react";

import { cn } from "./cn";

type Variant = "primary" | "secondary" | "ghost" | "danger" | "subtle";
type Size = "sm" | "md";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  loading?: boolean;
  icon?: ReactNode;
}

const VARIANTS: Record<Variant, string> = {
  primary: "border border-transparent bg-primary text-primary-fg hover:bg-primary-hover",
  secondary: "border border-subtle bg-surface text-ink hover:border-primary",
  ghost: "border border-transparent bg-transparent text-ink hover:bg-primary-soft/10",
  danger: "border border-transparent bg-danger text-white hover:opacity-90",
  subtle: "border border-transparent bg-primary-soft/15 text-primary hover:bg-primary-soft/25",
};

const SIZES: Record<Size, string> = {
  sm: "px-2.5 py-1 text-badge",
  md: "px-3 py-1.5 text-body",
};

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "secondary", size = "md", loading = false, icon, className, children, disabled, type = "button", ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 rounded-md font-medium transition-colors",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 focus-visible:ring-offset-canvas",
        "disabled:cursor-not-allowed disabled:opacity-50",
        VARIANTS[variant],
        SIZES[size],
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 size={14} strokeWidth={1.75} className="animate-spin" /> : icon}
      {children}
    </button>
  );
});
