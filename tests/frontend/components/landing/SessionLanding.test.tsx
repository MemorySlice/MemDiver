import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import "@testing-library/jest-dom/vitest";
import "@/i18n";

import { SessionLanding } from "@/components/landing/SessionLanding";
import { ThemeProvider } from "@/providers/ThemeProvider";

vi.mock("@/hooks/useSessionLoader", () => {
  const refresh = vi.fn(async () => {});
  return { useSessionLoader: () => ({ sessions: [], loading: false, refresh }) };
});

function drop(input: HTMLElement, entries: Record<string, string>, files: File[] = []) {
  fireEvent.drop(input, {
    dataTransfer: { files, getData: (kind: string) => entries[kind] ?? "" },
  });
}

describe("session landing file path drop", () => {
  it("fills the path for a local file URI", () => {
    render(<ThemeProvider><SessionLanding /></ThemeProvider>);
    const input = screen.getByRole("textbox", { name: "Drop a file or folder here, or enter a path" });
    drop(input, { "text/uri-list": "# drag\nfile:///captures/selected%20capture.msl" });
    expect(input).toHaveValue("/captures/selected capture.msl");
    expect(screen.getByRole("button", { name: /^Open$/ })).toBeEnabled();
  });

  it("offers Browse when a browser file has no usable server path", () => {
    render(<ThemeProvider><SessionLanding /></ThemeProvider>);
    const input = screen.getByRole("textbox", { name: "Drop a file or folder here, or enter a path" });
    drop(input, {}, [new File([], "known-name.msl")]);
    expect(input).toHaveValue("");
    expect(screen.getByRole("status")).toHaveTextContent("Browse for the file");
  });
});

it("uses Browse as the primary action until the path has content", () => {
  render(<ThemeProvider><SessionLanding /></ThemeProvider>);
  const input = screen.getByRole("textbox", { name: "Drop a file or folder here, or enter a path" });
  const browse = screen.getByRole("button", { name: "Browse…" });
  const open = screen.getByRole("button", { name: /^Open$/ });
  for (const value of ["", "  ", "/captures/a.msl", ""]) {
    fireEvent.change(input, { target: { value } });
    if (value.trim()) {
      expect(open).toBeEnabled();
      expect(open).toHaveClass("md-text-on-accent");
    } else {
      expect(open).toBeDisabled();
      expect(browse).toHaveClass("md-text-on-accent");
    }
  }
});
