import { useState } from "react";

import { Button, Modal, Select } from "../ui";
import {
  AUTH_MODES,
  DATA_CLASSES,
  EMPTY_ASSET_FORM,
  EMPTY_FLOW_FORM,
  IDENTITY_CONTROL_FLAGS,
  OP_TYPES,
  PRIVILEGE_TIERS,
  componentTypeOptions,
  type AssetFormValues,
  type FlowFormValues,
} from "../../lib/diagram";
export type { AssetFormValues, FlowFormValues } from "../../lib/diagram";

export interface XmlLoadModalProps {
  open: boolean;
  onClose: () => void;
  onLoad: (xml: string) => void;
}

export function XmlLoadModal({ open, onClose, onLoad }: XmlLoadModalProps) {
  const [xmlInput, setXmlInput] = useState("");
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Nạp file XML"
      size="lg"
      footer={
        <>
          <Button onClick={onClose}>Hủy</Button>
          <Button variant="primary" data-testid="xml-modal-load" onClick={() => onLoad(xmlInput)}>
            Nạp vào Draw.io
          </Button>
        </>
      }
    >
      <p className="mb-2 text-body text-muted">Dán nội dung file .drawio (XML thường hoặc nén).</p>
      <textarea
        value={xmlInput}
        onChange={(event) => setXmlInput(event.target.value)}
        rows={12}
        data-testid="xml-input"
        placeholder="<mxfile>...</mxfile>"
        className="w-full rounded-md border border-subtle bg-canvas p-2 font-mono text-[12px] text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      />
    </Modal>
  );
}

export interface AddAssetModalProps {
  open: boolean;
  onClose: () => void;
  busy: boolean;
  onSave: (values: AssetFormValues) => Promise<boolean> | boolean;
}

export function AddAssetModal({ open, onClose, busy, onSave }: AddAssetModalProps) {
  const [form, setForm] = useState<AssetFormValues>(EMPTY_ASSET_FORM);
  const submit = async () => {
    const ok = await onSave(form);
    if (ok) setForm(EMPTY_ASSET_FORM);
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Thêm asset"
      footer={
        <>
          <Button onClick={onClose}>Hủy</Button>
          <Button variant="primary" data-testid="asset-modal-save" loading={busy} onClick={() => void submit()}>
            Lưu asset
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <label className="flex flex-col gap-1 text-body">
          <span className="text-badge font-semibold uppercase tracking-wide text-muted">asset_key (^[a-z0-9-]+$)</span>
          <input
            value={form.asset_key}
            data-testid="new-asset-key"
            onChange={(event) => setForm((prev) => ({ ...prev, asset_key: event.target.value }))}
            placeholder="svc-payment-gw"
            className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 font-mono text-[12px] text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
        </label>
        <div className="grid grid-cols-2 gap-3">
          <label className="flex flex-col gap-1 text-body">
            <span className="text-badge font-semibold uppercase tracking-wide text-muted">owner_team</span>
            <input
              value={form.owner_team}
              data-testid="new-asset-owner"
              onChange={(event) => setForm((prev) => ({ ...prev, owner_team: event.target.value }))}
              placeholder="Team-Payment"
              className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            />
          </label>
          <Select
            label="zone"
            value={form.zone}
            data-testid="new-asset-zone"
            onChange={(event) => setForm((prev) => ({ ...prev, zone: event.target.value }))}
            options={["EXTERNAL", "DMZ", "APP", "DATA"].map((zone) => ({ value: zone, label: zone }))}
          />
        </div>
        <Select
          label="Loại thành phần"
          value={form.componentType}
          data-testid="new-asset-component-type"
          onChange={(event) => setForm((prev) => ({ ...prev, componentType: event.target.value }))}
          options={componentTypeOptions()}
        />
        {form.componentType === "people_actor" ? (
          <section className="space-y-3 rounded-card border border-subtle bg-canvas p-3" data-testid="people-actor-form">
            <p className="text-badge font-semibold uppercase tracking-wide text-muted">Con người &amp; Tài khoản</p>
            <div className="grid grid-cols-2 gap-3">
              <Select
                label="Bậc quyền tài khoản"
                value={form.privilegeTier}
                data-testid="new-asset-privilege-tier"
                onChange={(event) => setForm((prev) => ({ ...prev, privilegeTier: event.target.value }))}
                options={PRIVILEGE_TIERS.map((tier) => ({ value: tier.value, label: tier.label }))}
              />
              <label className="flex flex-col gap-1 text-body">
                <span className="text-badge font-semibold uppercase tracking-wide text-muted">Nhãn vai trò hiển thị</span>
                <input
                  value={form.actorLabel}
                  data-testid="new-asset-actor-label"
                  onChange={(event) => setForm((prev) => ({ ...prev, actorLabel: event.target.value }))}
                  placeholder="Khách hàng / Quản trị viên…"
                  className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 text-body text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                />
              </label>
            </div>
            <div className="flex flex-wrap gap-4 text-body">
              {IDENTITY_CONTROL_FLAGS.map((flag) => {
                const key = flag.key === "has_mfa" ? "hasMfa" : flag.key === "has_pam_jit" ? "hasPamJit" : "endpointEdr";
                return (
                  <label key={flag.key} className="flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={form[key]}
                      data-testid={`new-asset-${flag.key.replace(/_/g, "-")}`}
                      onChange={(event) => setForm((prev) => ({ ...prev, [key]: event.target.checked }))}
                      className="h-3.5 w-3.5 accent-[color:var(--primary)]"
                    />
                    <span>{flag.label}</span>
                  </label>
                );
              })}
            </div>
          </section>
        ) : null}
        <label className="flex flex-col gap-1 text-body">
          <span className="text-badge font-semibold uppercase tracking-wide text-muted">selectors (JSON)</span>
          <textarea
            value={form.selectors}
            data-testid="new-asset-selectors"
            onChange={(event) => setForm((prev) => ({ ...prev, selectors: event.target.value }))}
            rows={4}
            className="rounded-md border border-subtle bg-canvas p-2 font-mono text-[12px] text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
        </label>
      </div>
    </Modal>
  );
}

export interface AddFlowModalProps {
  open: boolean;
  onClose: () => void;
  busy: boolean;
  onSave: (values: FlowFormValues) => Promise<boolean> | boolean;
}

export function AddFlowModal({ open, onClose, busy, onSave }: AddFlowModalProps) {
  const [form, setForm] = useState<FlowFormValues>(EMPTY_FLOW_FORM);
  const submit = async () => {
    const ok = await onSave(form);
    if (ok) setForm(EMPTY_FLOW_FORM);
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Thêm flow"
      footer={
        <>
          <Button onClick={onClose}>Hủy</Button>
          <Button variant="primary" data-testid="flow-modal-save" loading={busy} onClick={() => void submit()}>
            Lưu flow
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        <label className="flex flex-col gap-1 text-body">
          <span className="text-badge font-semibold uppercase tracking-wide text-muted">flow_key (source-&gt;target:protocol)</span>
          <input
            value={form.flow_key}
            data-testid="new-flow-key"
            onChange={(event) => setForm((prev) => ({ ...prev, flow_key: event.target.value }))}
            placeholder="ext-user->svc-auth:https-login"
            className="rounded-md border border-subtle bg-surface px-2.5 py-1.5 font-mono text-[12px] text-ink focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
          />
        </label>
        <div className="grid grid-cols-2 gap-3">
          <Select
            label="auth_mode"
            value={form.auth_mode}
            onChange={(event) => setForm((prev) => ({ ...prev, auth_mode: event.target.value }))}
            options={AUTH_MODES.map((mode) => ({ value: mode, label: mode }))}
          />
          <Select
            label="op_type"
            value={form.op_type}
            onChange={(event) => setForm((prev) => ({ ...prev, op_type: event.target.value }))}
            options={OP_TYPES.map((op) => ({ value: op, label: op }))}
          />
        </div>
        <fieldset className="text-body">
          <legend className="text-badge font-semibold uppercase tracking-wide text-muted">data_class</legend>
          <div className="mt-1 flex flex-wrap gap-3">
            {DATA_CLASSES.map((dc) => (
              <label key={dc} className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={form.data_class.includes(dc)}
                  onChange={(event) =>
                    setForm((prev) => ({
                      ...prev,
                      data_class: event.target.checked ? [...prev.data_class, dc] : prev.data_class.filter((item) => item !== dc),
                    }))
                  }
                  className="h-3.5 w-3.5 accent-[color:var(--primary)]"
                />
                <span className="font-mono text-[12px]">{dc}</span>
              </label>
            ))}
          </div>
        </fieldset>
        <div className="flex flex-wrap gap-4 text-body">
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={form.crosses_trust_boundary}
              onChange={(event) => setForm((prev) => ({ ...prev, crosses_trust_boundary: event.target.checked }))}
              className="h-3.5 w-3.5 accent-[color:var(--color-primary)]"
            />
            crosses_trust_boundary
          </label>
          <label className="flex items-center gap-1.5">
            <input
              type="checkbox"
              checked={form.has_object_id_param}
              onChange={(event) => setForm((prev) => ({ ...prev, has_object_id_param: event.target.checked }))}
              className="h-3.5 w-3.5 accent-[color:var(--color-primary)]"
            />
            has_object_id_param
          </label>
        </div>
      </div>
    </Modal>
  );
}
