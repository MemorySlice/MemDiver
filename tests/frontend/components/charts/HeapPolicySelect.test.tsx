import { describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { HeapPolicySelect } from "@/components/charts/HeapPolicySelect";

describe("HeapPolicySelect", () => {
  it("offers user_data with a translated label and hint", () => {
    const onChange = vi.fn();
    render(<HeapPolicySelect value={undefined} onChange={onChange} testId="hp" />);
    const select = screen.getByTestId("hp") as HTMLSelectElement;
    const values = Array.from(select.options).map((o) => o.value);
    expect(values).toContain("user_data");
    expect(screen.getByRole("option", { name: "User data only" })).toBeInTheDocument();
    fireEvent.change(select, { target: { value: "user_data" } });
    expect(onChange).toHaveBeenCalledWith("user_data");
  });

  it("shows no raw i18n keys for any option", () => {
    render(<HeapPolicySelect value="user_data" onChange={() => {}} />);
    expect(document.body.textContent).not.toMatch(/candidates\.policy/);
  });

  it("offers no Automatic choice unless opted in (shared candidate filters)", () => {
    render(<HeapPolicySelect value={undefined} onChange={() => {}} testId="hp" />);
    const select = screen.getByTestId("hp") as HTMLSelectElement;
    expect(select).toHaveValue("annotate");
    expect(Array.from(select.options).map((o) => o.value)).not.toContain("");
  });

  it("with allowAutomatic, shows Automatic for undefined and reports undefined when chosen", () => {
    const onChange = vi.fn();
    render(<HeapPolicySelect allowAutomatic value="mask" onChange={onChange} testId="hp" />);
    const select = screen.getByTestId("hp") as HTMLSelectElement;
    expect(select.options[0]).toHaveTextContent("Automatic (default)");
    fireEvent.change(select, { target: { value: "" } });
    expect(onChange).toHaveBeenCalledWith(undefined);
  });
});
