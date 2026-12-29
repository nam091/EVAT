import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

import { MaskedTabs, type MaskedTabItem } from "./MaskedTabs";

const TABS: MaskedTabItem[] = [
  { value: "overview", label: "Tổng quan" },
  { value: "sac-notes", label: "SAC Exploit Notes", requires: "view_sac_notes" },
  { value: "va-evidence", label: "VA Raw Evidence", requires: "view_va_evidence" },
];

describe("MaskedTabs", () => {
  it("removes tabs whose required permission is missing from the DOM entirely", () => {
    render(<MaskedTabs tabs={TABS} permissions={{}} value="overview" onChange={() => undefined} />);
    expect(screen.getByRole("tab", { name: "Tổng quan" })).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "SAC Exploit Notes" })).not.toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "VA Raw Evidence" })).not.toBeInTheDocument();
    expect(screen.queryByText("SAC Exploit Notes")).not.toBeInTheDocument();
  });

  it("shows only the tabs granted to the current role", () => {
    render(
      <MaskedTabs
        tabs={TABS}
        permissions={{ view_sac_notes: true, view_va_evidence: false }}
        value="overview"
        onChange={() => undefined}
      />,
    );
    expect(screen.getByRole("tab", { name: "SAC Exploit Notes" })).toBeInTheDocument();
    expect(screen.queryByRole("tab", { name: "VA Raw Evidence" })).not.toBeInTheDocument();
  });

  it("shows all tabs when every permission is granted and reports selection changes", () => {
    const onChange = vi.fn();
    render(
      <MaskedTabs
        tabs={TABS}
        permissions={{ view_sac_notes: true, view_va_evidence: true }}
        value="overview"
        onChange={onChange}
      />,
    );
    fireEvent.click(screen.getByRole("tab", { name: "VA Raw Evidence" }));
    expect(onChange).toHaveBeenCalledWith("va-evidence");
  });

  it("renders nothing when no tab is permitted", () => {
    const { container } = render(
      <MaskedTabs
        tabs={[{ value: "sac-notes", label: "SAC Exploit Notes", requires: "view_sac_notes" }]}
        permissions={{}}
        value="sac-notes"
        onChange={() => undefined}
      />,
    );
    expect(container).toBeEmptyDOMElement();
  });
});
