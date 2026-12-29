import { useState } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { ConditionBuilder } from "./ConditionBuilder";
import type { RiskConditionTree } from "../../../lib/types";

function Harness({ initial, disabled }: { initial: RiskConditionTree; disabled?: boolean }) {
  const [value, setValue] = useState<RiskConditionTree>(initial);
  return (
    <div>
      <ConditionBuilder value={value} onChange={setValue} disabled={disabled} />
      <pre data-testid="tree-json">{JSON.stringify(value)}</pre>
    </div>
  );
}

describe("ConditionBuilder", () => {
  it("toggles AND/OR, adds leaves and nested groups capped at two levels", () => {
    render(<Harness initial={{ op: "AND", children: [{ type: "exposure_flag", flag: "is_public_ingress", value: true }] }} />);
    expect(screen.getByTestId("condition-builder")).toBeInTheDocument();
    expect(screen.getByTestId("condition-op-AND")).toHaveAttribute("aria-pressed", "true");

    fireEvent.click(screen.getByTestId("condition-op-OR"));
    expect(screen.getByTestId("condition-op-OR")).toHaveAttribute("aria-pressed", "true");
    expect(JSON.parse(screen.getByTestId("tree-json").textContent ?? "{}").op).toBe("OR");

    fireEvent.click(screen.getByTestId("condition-add-leaf"));
    expect(JSON.parse(screen.getByTestId("tree-json").textContent ?? "{}").children).toHaveLength(2);

    fireEvent.click(screen.getByTestId("condition-add-group"));
    const tree = JSON.parse(screen.getByTestId("tree-json").textContent ?? "{}") as { children: RiskConditionTree[] };
    expect(tree.children).toHaveLength(3);
    expect(tree.children[2]).toMatchObject({ op: "AND" });
    expect(screen.getByTestId("condition-nested-2")).toBeInTheDocument();
    expect(screen.queryByTestId("condition-nested-2-add-group")).not.toBeInTheDocument();
    expect(screen.getByTestId("condition-nested-2-add-leaf")).toBeInTheDocument();
  });

  it("edits leaf types and values without exposing raw JSON", () => {
    render(<Harness initial={{ op: "AND", children: [{ type: "exposure_flag", flag: "is_public_ingress", value: true }] }} />);
    fireEvent.change(screen.getByTestId("condition-child-0-flag"), { target: { value: "has_mfa" } });
    fireEvent.change(screen.getByTestId("condition-child-0-value"), { target: { value: "false" } });
    let tree = JSON.parse(screen.getByTestId("tree-json").textContent ?? "{}") as { children: Record<string, unknown>[] };
    expect(tree.children[0]).toMatchObject({ type: "exposure_flag", flag: "has_mfa", value: false });

    fireEvent.change(screen.getByTestId("condition-child-0-type"), { target: { value: "flow_attr" } });
    tree = JSON.parse(screen.getByTestId("tree-json").textContent ?? "{}") as { children: Record<string, unknown>[] };
    expect(tree.children[0]).toMatchObject({ type: "flow_attr", field: "auth_mode", op: "eq", value: "NONE" });
    fireEvent.change(screen.getByTestId("condition-child-0-field"), { target: { value: "data_class" } });
    fireEvent.click(screen.getByTestId("condition-child-0-data-FINANCIAL_TX"));
    tree = JSON.parse(screen.getByTestId("tree-json").textContent ?? "{}") as { children: Record<string, unknown>[] };
    expect(tree.children[0]).toMatchObject({ type: "flow_attr", field: "data_class", op: "contains_any" });
    expect(tree.children[0].value).toEqual(["PII", "FINANCIAL_TX"]);

    fireEvent.change(screen.getByTestId("condition-child-0-type"), { target: { value: "finding_match" } });
    fireEvent.change(screen.getByTestId("condition-child-0-jira"), { target: { value: "TM-Design" } });
    fireEvent.click(screen.getByTestId("condition-child-0-severity-Medium"));
    tree = JSON.parse(screen.getByTestId("tree-json").textContent ?? "{}") as { children: Record<string, unknown>[] };
    expect(tree.children[0]).toMatchObject({ type: "finding_match", jira_tag: "TM-Design" });
    expect(tree.children[0].severities).toEqual(["Critical", "High", "Medium"]);
  });

  it("removes children and disables editing in read-only mode", () => {
    render(
      <Harness
        initial={{
          op: "AND",
          children: [
            { type: "exposure_flag", flag: "has_mfa", value: false },
            { type: "control", control: "waf_blocking", value: true },
          ],
        }}
      />,
    );
    fireEvent.click(screen.getByTestId("condition-child-1-remove"));
    expect(JSON.parse(screen.getByTestId("tree-json").textContent ?? "{}").children).toHaveLength(1);
    expect(screen.getByTestId("condition-child-0-remove")).toBeDisabled();
  });

  it("hides add/remove controls when disabled", () => {
    const onChange = vi.fn();
    render(
      <ConditionBuilder
        value={{ op: "AND", children: [{ type: "exposure_flag", flag: "has_mfa", value: false }] }}
        onChange={onChange}
        disabled
      />,
    );
    expect(screen.queryByTestId("condition-add-leaf")).not.toBeInTheDocument();
    expect(screen.queryByTestId("condition-add-group")).not.toBeInTheDocument();
    expect(screen.queryByTestId("condition-child-0-remove")).not.toBeInTheDocument();
    expect(screen.getByTestId("condition-child-0-flag")).toBeDisabled();
  });
});
