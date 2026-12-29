import { Plus, Trash2 } from "lucide-react";

import { Button } from "../../ui";
import {
  AUTH_MODE_LABELS,
  CONTROL_LABELS,
  DATA_CLASS_LABELS,
  FLAG_LABELS,
  FLOW_FIELD_LABELS,
  OP_TYPE_LABELS,
  SEVERITY_LABELS,
  isConditionGroup,
} from "../../../lib/diagram";
import type { RiskConditionLeaf, RiskConditionTree } from "../../../lib/types";

const LEAF_TYPES: { value: RiskConditionLeaf["type"]; label: string }[] = [
  { value: "exposure_flag", label: "Cờ phơi nhiễm" },
  { value: "flow_attr", label: "Thuộc tính luồng" },
  { value: "finding_match", label: "Finding khớp" },
  { value: "control", label: "Kiểm soát bù trừ" },
  { value: "actor_mode", label: "Tác nhân" },
];

const FLOW_FIELDS = Object.keys(FLOW_FIELD_LABELS);
const BOOLEAN_FIELDS = new Set(["crosses_trust_boundary", "has_object_id_param"]);
const VERIFY_FIELDS = new Set([
  "idempotency_implemented",
  "object_level_authz_verified",
  "sensitive_logging_masked",
  "rate_limit_and_lockout_verified",
  "webhook_hmac_and_replay_verified",
]);
const VERIFY_OPTIONS = [
  { value: "UNKNOWN", label: "Chưa xác minh" },
  { value: "VERIFIED_TRUE", label: "Đạt" },
  { value: "VERIFIED_FALSE", label: "Không đạt" },
];

function defaultLeaf(type: RiskConditionLeaf["type"]): RiskConditionLeaf {
  if (type === "flow_attr") return { type, field: "auth_mode", op: "eq", value: "NONE" };
  if (type === "finding_match") return { type, jira_tag: "VA-CVE", severities: ["Critical", "High"] };
  if (type === "control") return { type, control: "waf_blocking", value: true };
  if (type === "actor_mode") return { type, value: "COMPROMISED" };
  return { type: "exposure_flag", flag: "is_public_ingress", value: true };
}

function normalizeTree(tree: RiskConditionTree | null | undefined): { op: "AND" | "OR"; children: RiskConditionTree[] } {
  if (isConditionGroup(tree)) return { op: tree.op, children: tree.children.length > 0 ? tree.children : [defaultLeaf("exposure_flag")] };
  if (tree) return { op: "AND", children: [tree] };
  return { op: "AND", children: [defaultLeaf("exposure_flag")] };
}

function SelectField({
  label,
  value,
  options,
  disabled,
  testId,
  onChange,
}: {
  label: string;
  value: string;
  options: { value: string; label: string }[];
  disabled?: boolean;
  testId: string;
  onChange: (value: string) => void;
}) {
  return (
    <label className="flex min-w-0 flex-col gap-0.5 text-[11px] text-muted">
      <span className="font-medium">{label}</span>
      <select
        value={value}
        disabled={disabled}
        data-testid={testId}
        onChange={(event) => onChange(event.target.value)}
        className="min-w-0 rounded-md border border-subtle bg-surface px-1.5 py-1 text-[12px] text-ink disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
      </select>
    </label>
  );
}

function LeafEditor({
  leaf,
  disabled,
  testId,
  onChange,
}: {
  leaf: RiskConditionLeaf;
  disabled?: boolean;
  testId: string;
  onChange: (next: RiskConditionLeaf) => void;
}) {
  const type = leaf.type;
  const update = (patch: Partial<RiskConditionLeaf>) => onChange({ ...leaf, ...patch } as RiskConditionLeaf);
  return (
    <div className="grid min-w-0 flex-1 gap-1.5 sm:grid-cols-2" data-testid={testId}>
      <SelectField
        label="Loại điều kiện"
        value={type}
        options={LEAF_TYPES}
        disabled={disabled}
        testId={`${testId}-type`}
        onChange={(value) => onChange(defaultLeaf(value as RiskConditionLeaf["type"]))}
      />
      {type === "exposure_flag" ? (
        <>
          <SelectField
            label="Cờ phơi nhiễm"
            value={leaf.flag ?? "is_public_ingress"}
            options={Object.entries(FLAG_LABELS).map(([value, label]) => ({ value, label }))}
            disabled={disabled}
            testId={`${testId}-flag`}
            onChange={(value) => update({ flag: value })}
          />
          <SelectField
            label="Giá trị"
            value={leaf.value === true ? "true" : "false"}
            options={[
              { value: "true", label: "Bật" },
              { value: "false", label: "Tắt" },
            ]}
            disabled={disabled}
            testId={`${testId}-value`}
            onChange={(value) => update({ value: value === "true" })}
          />
        </>
      ) : null}
      {type === "flow_attr" ? (
        <>
          <SelectField
            label="Thuộc tính luồng"
            value={leaf.field ?? "auth_mode"}
            options={FLOW_FIELDS.map((value) => ({ value, label: FLOW_FIELD_LABELS[value] ?? value }))}
            disabled={disabled}
            testId={`${testId}-field`}
            onChange={(value) => {
              const next: Partial<RiskConditionLeaf> = { field: value, op: "eq" };
              if (value === "auth_mode") next.value = "NONE";
              else if (value === "op_type") next.value = "WRITE";
              else if (value === "data_class") {
                next.op = "contains_any";
                next.value = ["PII"];
              } else if (BOOLEAN_FIELDS.has(value)) next.value = true;
              else if (VERIFY_FIELDS.has(value)) next.value = "UNKNOWN";
              else next.value = "";
              update(next);
            }}
          />
          <SelectField
            label="Toán tử"
            value={leaf.op ?? "eq"}
            options={[
              { value: "eq", label: "Bằng" },
              { value: "ne", label: "Khác" },
              { value: "in", label: "Thuộc danh sách" },
              { value: "contains_any", label: "Chứa một trong" },
            ]}
            disabled={disabled}
            testId={`${testId}-op`}
            onChange={(value) => update({ op: value })}
          />
          {leaf.field === "auth_mode" ? (
            <SelectField
              label="Giá trị"
              value={String(leaf.value ?? "NONE")}
              options={Object.entries(AUTH_MODE_LABELS).map(([value, label]) => ({ value, label }))}
              disabled={disabled}
              testId={`${testId}-value`}
              onChange={(value) => update({ value })}
            />
          ) : null}
          {leaf.field === "op_type" ? (
            <SelectField
              label="Giá trị"
              value={String(leaf.value ?? "WRITE")}
              options={Object.entries(OP_TYPE_LABELS).map(([value, label]) => ({ value, label }))}
              disabled={disabled}
              testId={`${testId}-value`}
              onChange={(value) => update({ value })}
            />
          ) : null}
          {leaf.field && BOOLEAN_FIELDS.has(leaf.field) ? (
            <SelectField
              label="Giá trị"
              value={leaf.value === true ? "true" : "false"}
              options={[
                { value: "true", label: "Bật" },
                { value: "false", label: "Tắt" },
              ]}
              disabled={disabled}
              testId={`${testId}-value`}
              onChange={(value) => update({ value: value === "true" })}
            />
          ) : null}
          {leaf.field && VERIFY_FIELDS.has(leaf.field) ? (
            <SelectField
              label="Giá trị"
              value={String(leaf.value ?? "UNKNOWN")}
              options={VERIFY_OPTIONS}
              disabled={disabled}
              testId={`${testId}-value`}
              onChange={(value) => update({ value })}
            />
          ) : null}
          {leaf.field === "data_class" ? (
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] sm:col-span-2">
              {Object.entries(DATA_CLASS_LABELS).map(([value, label]) => {
                const selected = Array.isArray(leaf.value) ? leaf.value.map(String) : [];
                return (
                  <label key={value} className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      checked={selected.includes(value)}
                      disabled={disabled}
                      data-testid={`${testId}-data-${value}`}
                      onChange={(event) => {
                        const next = event.target.checked ? [...selected, value] : selected.filter((item) => item !== value);
                        update({ value: next });
                      }}
                      className="h-3 w-3 accent-[color:var(--primary)]"
                    />
                    <span>{label}</span>
                  </label>
                );
              })}
            </div>
          ) : null}
        </>
      ) : null}
      {type === "finding_match" ? (
        <>
          <SelectField
            label="Nguồn finding"
            value={leaf.jira_tag ?? "VA-CVE"}
            options={[
              { value: "VA-CVE", label: "VA-CVE" },
              { value: "TM-Design", label: "TM-Design" },
            ]}
            disabled={disabled}
            testId={`${testId}-jira`}
            onChange={(value) => update({ jira_tag: value })}
          />
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] sm:col-span-2">
            {Object.entries(SEVERITY_LABELS).map(([value, label]) => {
              const selected = leaf.severities ?? [];
              return (
                <label key={value} className="flex items-center gap-1">
                  <input
                    type="checkbox"
                    checked={selected.includes(value)}
                    disabled={disabled}
                    data-testid={`${testId}-severity-${value}`}
                    onChange={(event) => {
                      const next = event.target.checked ? [...selected, value] : selected.filter((item) => item !== value);
                      update({ severities: next });
                    }}
                    className="h-3 w-3 accent-[color:var(--primary)]"
                  />
                  <span>{label}</span>
                </label>
              );
            })}
          </div>
        </>
      ) : null}
      {type === "control" ? (
        <>
          <SelectField
            label="Kiểm soát"
            value={leaf.control ?? "waf_blocking"}
            options={Object.entries(CONTROL_LABELS).map(([value, label]) => ({ value, label }))}
            disabled={disabled}
            testId={`${testId}-control`}
            onChange={(value) => update({ control: value })}
          />
          <SelectField
            label="Giá trị"
            value={leaf.value === true ? "true" : "false"}
            options={[
              { value: "true", label: "Bật" },
              { value: "false", label: "Tắt" },
            ]}
            disabled={disabled}
            testId={`${testId}-value`}
            onChange={(value) => update({ value: value === "true" })}
          />
        </>
      ) : null}
      {type === "actor_mode" ? (
        <SelectField
          label="Tác nhân"
          value={String(leaf.value ?? "COMPROMISED")}
          options={[
            { value: "COMPROMISED", label: "Tài khoản bị chiếm quyền" },
            { value: "NEGLIGENT", label: "Bất cẩn" },
            { value: "MALICIOUS_INSIDER", label: "Nội bộ độc hại" },
          ]}
          disabled={disabled}
          testId={`${testId}-value`}
          onChange={(value) => update({ value })}
        />
      ) : null}
    </div>
  );
}

function GroupEditor({
  group,
  depth,
  disabled,
  testId,
  onChange,
}: {
  group: { op: "AND" | "OR"; children: RiskConditionTree[] };
  depth: number;
  disabled?: boolean;
  testId: string;
  onChange: (next: { op: "AND" | "OR"; children: RiskConditionTree[] }) => void;
}) {
  const canNest = depth === 0;
  const updateChild = (index: number, next: RiskConditionTree) => {
    onChange({ ...group, children: group.children.map((child, i) => (i === index ? next : child)) });
  };
  const removeChild = (index: number) => {
    if (group.children.length <= 1) return;
    onChange({ ...group, children: group.children.filter((_, i) => i !== index) });
  };
  const addLeaf = () => onChange({ ...group, children: [...group.children, defaultLeaf("exposure_flag")] });
  const addGroup = () => {
    if (!canNest) return;
    onChange({ ...group, children: [...group.children, { op: "AND", children: [defaultLeaf("exposure_flag")] }] });
  };
  return (
    <div
      data-testid={testId}
      data-depth={depth}
      className={`space-y-2 rounded-card border p-2.5 ${depth === 0 ? "border-subtle bg-canvas" : "border-primary/30 bg-primary-soft/10"}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="inline-flex rounded-md border border-subtle bg-surface p-0.5" role="group" aria-label="Toán tử điều kiện">
          {(["AND", "OR"] as const).map((op) => (
            <button
              key={op}
              type="button"
              disabled={disabled}
              data-testid={`${testId}-op-${op}`}
              aria-pressed={group.op === op}
              onClick={() => onChange({ ...group, op })}
              className={`rounded px-2 py-1 text-[11px] font-semibold transition-colors disabled:opacity-60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary ${
                group.op === op ? "bg-primary text-white" : "text-muted hover:text-ink"
              }`}
            >
              {op === "AND" ? "VÀ (tất cả)" : "HOẶC (một trong)"}
            </button>
          ))}
        </div>
        {!disabled ? (
          <div className="flex items-center gap-1">
            <Button size="sm" variant="secondary" data-testid={`${testId}-add-leaf`} icon={<Plus size={12} strokeWidth={1.75} />} onClick={addLeaf}>
              Thêm điều kiện
            </Button>
            {canNest ? (
              <Button size="sm" variant="secondary" data-testid={`${testId}-add-group`} icon={<Plus size={12} strokeWidth={1.75} />} onClick={addGroup}>
                Thêm nhóm
              </Button>
            ) : null}
          </div>
        ) : null}
      </div>
      <div className="space-y-2">
        {group.children.map((child, index) => {
          const childTestId = `${testId}-child-${index}`;
          return (
            <div key={index} className="flex items-start gap-1.5" data-testid={childTestId}>
              <div className="min-w-0 flex-1">
                {isConditionGroup(child) ? (
                  <GroupEditor
                    group={normalizeTree(child)}
                    depth={depth + 1}
                    disabled={disabled}
                    testId={`${testId}-nested-${index}`}
                    onChange={(next) => updateChild(index, next)}
                  />
                ) : (
                  <LeafEditor
                    leaf={child}
                    disabled={disabled}
                    testId={childTestId}
                    onChange={(next) => updateChild(index, next)}
                  />
                )}
              </div>
              {!disabled ? (
                <button
                  type="button"
                  aria-label="Xóa điều kiện"
                  data-testid={`${childTestId}-remove`}
                  disabled={group.children.length <= 1}
                  onClick={() => removeChild(index)}
                  className="mt-1 rounded p-1 text-muted hover:bg-surface hover:text-danger disabled:cursor-not-allowed disabled:opacity-30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
                >
                  <Trash2 size={13} strokeWidth={1.75} />
                </button>
              ) : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}

export interface ConditionBuilderProps {
  value: RiskConditionTree;
  onChange: (next: RiskConditionTree) => void;
  disabled?: boolean;
  testIdPrefix?: string;
}

export function ConditionBuilder({ value, onChange, disabled, testIdPrefix = "condition" }: ConditionBuilderProps) {
  const group = normalizeTree(value);
  return (
    <div data-testid={`${testIdPrefix}-builder`} className="space-y-2">
      <GroupEditor group={group} depth={0} disabled={disabled} testId={testIdPrefix} onChange={onChange} />
    </div>
  );
}
