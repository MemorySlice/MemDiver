import { beforeEach, expect, it, vi } from "vitest";
import "@/i18n";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom/vitest";

import { RamMapBookmarks } from "@/components/image/RamMapBookmarks";

beforeEach(() => localStorage.clear());

it("restores exact physical ranges after reopening and keys them by image identity", () => {
  const onRestore = vi.fn();
  const current = { pfn: 0x100000000001, frames: 3 };
  const first = render(<RamMapBookmarks captureId="first" current={current} onRestore={onRestore} />);
  fireEvent.click(screen.getByRole("button", { name: "Bookmark selection" }));
  expect(screen.getByRole("button", { name: "Selection bookmarked" })).toBeDisabled();
  first.unmount();

  const other = render(<RamMapBookmarks captureId="second" onRestore={onRestore} />);
  expect(screen.queryByText("Bookmarks (1)")).not.toBeInTheDocument();
  other.unmount();

  render(<RamMapBookmarks captureId="first" onRestore={onRestore} />);
  fireEvent.click(screen.getByText("Bookmarks (1)"));
  fireEvent.click(screen.getByRole("button", { name: "0x100000000001000–0x100000000004000" }));
  expect(onRestore).toHaveBeenCalledWith(current);
});
