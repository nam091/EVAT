export function JsonBlock({ value, className }: { value: unknown; className?: string }) {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return (
    <pre
      className={`overflow-x-auto whitespace-pre-wrap break-words rounded-md border border-subtle bg-canvas p-3 font-mono text-[12px] ${className ?? ""}`}
    >
      {text}
    </pre>
  );
}
