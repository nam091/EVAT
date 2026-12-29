import type { SelectHTMLAttributes } from "react";

import { cn } from "./cn";

export interface SelectOption {
  value: string;
  label: string;
  group?: string;
}

export interface SelectProps extends SelectHTMLAttributes<HTMLSelectElement> {
  label?: string;
  options: SelectOption[];
  inline?: boolean;
}

export function Select({ label, options, className, id, inline = false, ...rest }: SelectProps) {
  const selectId = id ?? (label ? `select-${label.replace(/\s+/g, "-").toLowerCase()}` : undefined);
  const groups = new Map<string, SelectOption[]>();
  const ungrouped: SelectOption[] = [];
  for (const option of options) {
    if (option.group) {
      const list = groups.get(option.group) ?? [];
      list.push(option);
      groups.set(option.group, list);
    } else {
      ungrouped.push(option);
    }
  }
  return (
    <label className={inline ? "inline-flex items-center gap-1 text-body" : "flex flex-col gap-1 text-body"}>
      {label ? (
        <span className={inline ? "whitespace-nowrap text-badge font-medium text-muted" : "text-badge font-semibold uppercase tracking-wide text-muted"}>
          {label}{inline ? ":" : ""}
        </span>
      ) : null}
      <select
        id={selectId}
        {...rest}
        className={cn(
          "rounded-md border border-subtle bg-surface px-2.5 text-body text-ink",
          inline ? "h-8 py-1" : "py-1.5",
          "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary",
          className,
        )}
      >
        {ungrouped.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
        {[...groups.entries()].map(([group, groupOptions]) => (
          <optgroup key={group} label={group}>
            {groupOptions.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </optgroup>
        ))}
      </select>
    </label>
  );
}
