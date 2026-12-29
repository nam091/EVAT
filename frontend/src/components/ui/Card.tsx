import type { ComponentPropsWithoutRef, ReactNode } from "react";

import { cn } from "./cn";

export function Card({ className, children, ...rest }: ComponentPropsWithoutRef<"section"> & { children: ReactNode }) {
  return (
    <section {...rest} className={cn("rounded-card border border-subtle bg-surface", className)}>
      {children}
    </section>
  );
}

export function CardHeader({
  title,
  subtitle,
  actions,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <header className="flex flex-wrap items-start justify-between gap-3 border-b border-subtle px-4 py-3">
      <div>
        <h2 className="text-card-title font-semibold">{title}</h2>
        {subtitle ? <p className="mt-0.5 text-body text-muted">{subtitle}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </header>
  );
}

export function CardBody({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn("px-4 py-3", className)}>{children}</div>;
}
