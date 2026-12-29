import { useEffect, useState } from "react";

import { Button, Modal, Select } from "../ui";

export type ArchitectureYamlMode = "merge" | "replace";

export interface YamlImportModalProps {
  open: boolean;
  onClose: () => void;
  busy: boolean;
  onImport: (file: File, mode: ArchitectureYamlMode) => Promise<boolean>;
}

export function YamlImportModal({ open, onClose, busy, onImport }: YamlImportModalProps) {
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<ArchitectureYamlMode>("merge");

  useEffect(() => {
    if (!open) {
      setFile(null);
      setMode("merge");
    }
  }, [open]);

  const submit = async () => {
    if (!file) return;
    await onImport(file, mode);
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Nạp Architecture YAML"
      footer={
        <>
          <Button onClick={onClose}>Hủy</Button>
          <Button
            variant="primary"
            data-testid="yaml-import-submit"
            loading={busy}
            disabled={!file}
            onClick={() => void submit()}
          >
            Nạp YAML
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <p className="text-body text-muted">
          Chọn file <span className="font-mono">.yaml</span> / <span className="font-mono">.yml</span> (tối đa 2MB) để tạo/cập nhật
          assets, people_actor và flows, sau đó tự dựng sơ đồ Draw.io.
        </p>
        <label className="flex flex-col gap-1 text-body">
          <span className="text-badge font-semibold uppercase tracking-wide text-muted">File Architecture YAML</span>
          <input
            type="file"
            accept=".yaml,.yml,application/yaml,text/yaml"
            data-testid="yaml-import-file"
            onChange={(event) => setFile(event.target.files?.[0] ?? null)}
            className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink file:mr-2 file:rounded file:border-0 file:bg-canvas file:px-2 file:py-1 file:text-badge file:font-semibold file:text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
        </label>
        <Select
          label="Chế độ nạp"
          value={mode}
          data-testid="yaml-import-mode"
          onChange={(event) => setMode(event.target.value as ArchitectureYamlMode)}
          options={[
            { value: "merge", label: "Gộp / cập nhật (giữ asset, flow khác)" },
            { value: "replace", label: "Thay mới (xóa asset, flow không có trong YAML)" },
          ]}
        />
        {mode === "replace" ? (
          <p data-testid="yaml-import-replace-warning" className="rounded-md border border-danger bg-danger-tint px-3 py-2 text-body text-danger">
            Chế độ thay mới sẽ xóa toàn bộ asset/flow hiện có của dự án trước khi nạp YAML.
          </p>
        ) : null}
      </div>
    </Modal>
  );
}
