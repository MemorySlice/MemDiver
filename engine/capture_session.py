"""Store capture-folder session state and its filesystem references."""

from typing import Literal

from pydantic import BaseModel, Field


class ImageContributionIssue(BaseModel):
    """Record why an image cannot contribute to the current selection."""

    kind: Literal["preflight", "target_missing", "target_ambiguous", "profile_mismatch",
                  "no_pages", "coverage_unknown", "source_changed", "extraction_failed"]
    message: str | None = None


class CaptureSessionEntry(BaseModel):
    """Store source metadata, selection, and extraction state for one capture."""

    path: str
    size: int = Field(ge=0)
    mtime_ns: str | None = Field(default=None, pattern=r"^-?[0-9]+$")
    selected: bool = True
    excluded: bool = False
    check: Literal["unchecked", "ready", "incompatible", "failed"] = "unchecked"
    pid: int | None = Field(default=None, gt=0)
    view_path: str | None = None
    extraction_path: str | None = None
    contribution_issue: ImageContributionIssue | None = None
    captured_bytes: int | None = Field(default=None, ge=0)
    reused: bool | None = None


class CaptureFolderSession(BaseModel):
    """Store a folder inventory and the state needed to reopen its workspace."""

    path: str
    kind: Literal["process-dumps", "memory-images"]
    captures: list[CaptureSessionEntry]
    profile_path: str | None = None
    process_name: str | None = None
    executable_path: str | None = None
    last_view: Literal["one", "compare", "hunt"] = "one"
    extraction_pending: bool = False
    extraction_task_id: str | None = None
    include_ambiguous: bool = False
    selected_hunt_id: str | None = None
    hunt_phase: Literal["localize", "signature", "plugin"] = "localize"
    selected_finding: int = Field(default=0, ge=0)

    def filesystem_paths(self) -> list[str]:
        """Return the nonblank paths used to reopen the session.

        Include the source folder, profile, captures, views, and extracted
        files. The target executable path is part of process selection.
        """
        paths = [self.path, self.profile_path]
        for capture in self.captures:
            paths.extend((capture.path, capture.view_path, capture.extraction_path))
        return [path for path in paths if path and path.strip()]
