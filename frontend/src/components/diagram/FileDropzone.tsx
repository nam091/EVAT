import { useState, type DragEvent, type ReactNode } from "react";
import { FileUp, Upload } from "lucide-react";

export interface FileDropzoneProps {
  label: string;
  hint: string;
  accept: string;
  file?: File | null;
  onFile?: (file: File | null) => void;
  multiple?: boolean;
  files?: File[];
  onFiles?: (files: File[]) => void;
  testId: string;
  inputTestId: string;
  icon: ReactNode;
}

export function FileDropzone({
  label,
  hint,
  accept,
  file = null,
  onFile,
  multiple = false,
  files = [],
  onFiles,
  testId,
  inputTestId,
  icon,
}: FileDropzoneProps) {
  const [dragging, setDragging] = useState(false);
  const inputId = `${testId}-input`;
  const selectedFiles = multiple ? files : file ? [file] : [];

  const handleFiles = (list: FileList | null) => {
    const incoming = Array.from(list ?? []);
    if (multiple) {
      onFiles?.(incoming);
    } else {
      onFile?.(incoming[0] ?? null);
    }
  };

  const onDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setDragging(false);
    handleFiles(event.dataTransfer.files);
  };

  return (
    <div
      data-testid={testId}
      onDragOver={(event) => {
        event.preventDefault();
        setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={onDrop}
      className={`rounded-[10px] border border-dashed px-3 py-3 transition-colors ${
        dragging ? "border-primary bg-primary-soft/10" : "border-subtle bg-canvas/60"
      }`}
    >
      <input
        id={inputId}
        type="file"
        accept={accept}
        multiple={multiple}
        data-testid={inputTestId}
        className="sr-only"
        onChange={(event) => {
          handleFiles(event.target.files);
          event.target.value = "";
        }}
      />
      <label htmlFor={inputId} className="flex cursor-pointer items-start gap-2.5">
        <span className="mt-0.5 rounded-md bg-surface p-1.5 text-primary shadow-sm">{icon}</span>
        <span className="min-w-0 flex-1">
          <span className="block text-body font-semibold text-ink">{label}</span>
          <span className="mt-0.5 block text-badge text-muted">{hint}</span>
          {selectedFiles.length > 0 ? (
            <span className="mt-1.5 flex min-w-0 items-center gap-1.5 rounded-md bg-surface px-2 py-1 text-badge text-ink">
              <FileUp size={12} strokeWidth={1.75} className="shrink-0 text-primary" />
              {multiple ? (
                <span className="min-w-0 truncate font-mono">{selectedFiles.length} file đã chọn</span>
              ) : (
                <span className="min-w-0 truncate font-mono">{selectedFiles[0].name}</span>
              )}
            </span>
          ) : (
            <span className="mt-1.5 inline-flex items-center gap-1 text-badge font-medium text-primary">
              <Upload size={12} strokeWidth={1.75} /> Chọn hoặc kéo thả file
            </span>
          )}
        </span>
      </label>
    </div>
  );
}
