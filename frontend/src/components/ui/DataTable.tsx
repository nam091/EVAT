import type { ReactNode } from "react";

import { cn } from "./cn";

export interface Column<T> {
  key: string;
  header: ReactNode;
  render?: (row: T) => ReactNode;
  className?: string;
  mono?: boolean;
  numeric?: boolean;
}

export interface DataTableProps<T> {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  empty?: ReactNode;
  loading?: boolean;
  onRowClick?: (row: T) => void;
  rowClassName?: (row: T) => string | undefined;
  selectedKeys?: Set<string>;
  onToggleRow?: (key: string) => void;
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  empty = "Không có dữ liệu",
  loading = false,
  onRowClick,
  rowClassName,
  selectedKeys,
  onToggleRow,
}: DataTableProps<T>) {
  const selectable = Boolean(selectedKeys && onToggleRow);
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-body">
        <thead>
          <tr className="bg-canvas text-muted">
            {selectable ? <th className="w-8 px-3 py-2" aria-label="Chọn" /> : null}
            {columns.map((col) => (
              <th
                key={col.key}
                scope="col"
                className={cn(
                  "whitespace-nowrap px-3 py-2 text-left align-middle text-badge font-semibold uppercase tracking-wide",
                  col.numeric && "text-right",
                  col.className,
                )}
              >
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {loading ? (
            <tr>
              <td colSpan={columns.length + (selectable ? 1 : 0)} className="px-3 py-6 text-center align-middle text-muted">
                Đang tải…
              </td>
            </tr>
          ) : rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length + (selectable ? 1 : 0)} className="px-3 py-6 text-center align-middle text-muted">
                {empty}
              </td>
            </tr>
          ) : (
            rows.map((row) => {
              const key = rowKey(row);
              return (
                <tr
                  key={key}
                  onClick={onRowClick ? () => onRowClick(row) : undefined}
                  className={cn(
                    "border-t border-subtle align-middle",
                    onRowClick && "cursor-pointer hover:bg-canvas",
                    rowClassName?.(row),
                  )}
                >
                  {selectable ? (
                    <td className="px-3 py-2 align-middle" onClick={(event) => event.stopPropagation()}>
                      <input
                        type="checkbox"
                        aria-label={`Chọn ${key}`}
                        checked={selectedKeys?.has(key) ?? false}
                        onChange={() => onToggleRow?.(key)}
                        className="h-3.5 w-3.5 accent-[color:var(--primary)]"
                      />
                    </td>
                  ) : null}
                  {columns.map((col) => (
                    <td
                      key={col.key}
                      className={cn(
                        "px-3 py-2 align-middle",
                        col.mono && "font-mono text-[12px] break-all",
                        col.numeric && "tabular-nums text-right",
                        col.className,
                      )}
                    >
                      {col.render ? col.render(row) : String((row as Record<string, unknown>)[col.key] ?? "—")}
                    </td>
                  ))}
                </tr>
              );
            })
          )}
        </tbody>
      </table>
    </div>
  );
}
