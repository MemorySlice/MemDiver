"""Memory-image producers: probe, profile, open (``.mdview``), processes, extract.

The ``image.*`` capabilities (plan T1.7). Thin, surface-agnostic wrappers over
:mod:`memdiver.core.image` that return a :class:`ServiceResult` with a plain-JSON
payload and RAISE a :class:`CapabilityError` on bad input. Volatility 3 and
pakunoda are the optional ``memdiver[image]`` extra and load lazily.

Cost model (why REST/MCP run some of these as jobs):

* ``image_probe_result`` never hashes the image and never runs pakunoda; banners
  (a raw scan that may read the whole image) are opt-in.
* ``image_profile_result`` may run pakunoda (~15 s, mmaps the whole image).
* ``image_open_view_result`` hashes the image (cached by path/size/mtime, but the
  first pass over a multi-GB file is slow).
* ``image_extract_process_result`` walks every VMA of a process.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.analysis.case import case_path
from memdiver.core.image.context import (
    ImageContext,
    cache_dir,
    file_sha256,
    get_image_context,
)
from memdiver.core.image.profiles import (
    CacheProvider,
    DraftProvider,
    ExplicitProvider,
    ProfileChain,
    ProfileResolution,
    default_chain,
    plausible_banners_first,
    scan_linux_banners,
)
from memdiver.core.image.pakunoda_view import require_va_bits
from memdiver.core.image.view_descriptor import (
    SUFFIX,
    PagingSpec,
    ProfileRef,
    ViewDescriptor,
    ViewKind,
)
from memdiver.core.path_sandbox import admit
from memdiver.core.service_errors import invalid_input, CapabilityError, ErrorCategory, require_file
from memdiver.core.service_result import ServiceResult

#: Banners a probe reports at most (``banners=True`` only).
PROBE_BANNER_LIMIT = 4

#: Label of the physical-memory-map rows written into an extracted ``.msl``.
PHYSICAL_RANGE_LABEL = "System RAM"

#: Result of ``pslist`` rows beyond this are cut (a Linux box rarely has more).
DEFAULT_PROCESS_LIMIT = 100_000


def _image_file(image_path: str) -> Path:
    return require_file(image_path, param="image_path", label="memory image",
                        code="image_not_found", resolve=True)


def _isf_file(isf: Optional[str]) -> Optional[Path]:
    if not isf:
        return None
    path = Path(isf).expanduser()
    if not path.is_file():
        raise CapabilityError(f"ISF file not found: {path}",
                              category=ErrorCategory.NOT_FOUND, code="isf_not_found")
    return path.resolve()


def _tool_versions() -> Dict[str, Optional[str]]:
    """Versions of the optional image dependencies (``None`` when not installed)."""
    versions: Dict[str, Optional[str]] = {"volatility3": None, "pakunoda": None}
    try:
        from volatility3.framework import constants
        versions["volatility3"] = str(constants.PACKAGE_VERSION)
    except ImportError:
        pass
    try:
        import pakunoda
        versions["pakunoda"] = str(pakunoda.__version__)
    except ImportError:
        pass
    return versions


def _known_sha256(image: Path) -> Optional[str]:
    """The image's sha256 when ``file_sha256`` already cached it; never hashes."""
    stat = image.stat()
    key = f"{image}|{stat.st_size}|{stat.st_mtime_ns}"   # file_sha256's index key
    try:
        index = json.loads((cache_dir() / "sha256_index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    value = index.get(key)
    return str(value) if value else None


def _resolution_dict(hit: ProfileResolution, chain: ProfileChain) -> Dict[str, Any]:
    return {"status": "found", "isf": str(hit.isf_path), "sha256": hit.sha256,
            "origin": hit.origin, "banner": hit.banner, "details": hit.details,
            "attempts": [list(a) for a in chain.attempts]}


def _cheap_chain(isf: Optional[Path]) -> ProfileChain:
    """Explicit + cache providers only: never pakunoda, never a raw banner scan."""
    return ProfileChain([ExplicitProvider(isf), CacheProvider()])


def _probe_profile(image: Path, isf: Optional[Path]) -> Dict[str, Any]:
    sha = _known_sha256(image)
    if sha is None and isf is not None:
        sha = ""   # the explicit provider never looks at the hash
    if sha is None:
        return {"status": "unknown",
                "reason": "image not hashed yet; run `image profile` or `image open`"}
    chain = _cheap_chain(isf)
    try:
        return _resolution_dict(chain.resolve(image, sha), chain)
    except CapabilityError:
        return {"status": "missing", "attempts": [list(a) for a in chain.attempts]}


def image_probe_result(image_path: str, banners: bool = False,
                       isf: Optional[str] = None) -> "ServiceResult":
    """Size, physical layer chain, optional banners and the cached-profile status."""
    image = _image_file(image_path)
    isf_file = _isf_file(isf)
    image_ctx = ImageContext.build(image, None)
    payload: Dict[str, Any] = {
        "image": str(image), "size": image.stat().st_size,
        "physical_layer_chain": image_ctx.describe()["physical_layer_chain"],
        "image_sha256": _known_sha256(image),
        "profile": _probe_profile(image, isf_file), "versions": _tool_versions()}
    if banners:
        payload["banners"] = [b.decode("utf-8", errors="replace")
                              for b in plausible_banners_first(
                                  scan_linux_banners(image, PROBE_BANNER_LIMIT))]
    return ServiceResult.ok(payload)


def _full_chain(isf: Optional[Path], allow_pakunoda: bool,
                progress: Optional[Callable[[str, float], None]] = None,
                cancel: Optional[Callable[[], bool]] = None) -> ProfileChain:
    chain = default_chain(isf, progress=progress, cancel=cancel)
    if not allow_pakunoda:
        chain.providers = [p for p in chain.providers if p.name != "pakunoda"]
    return chain


def image_profile_result(image_path: str, isf: Optional[str] = None,
                         allow_pakunoda: bool = True,
                         progress: Optional[Callable[[str, float], None]] = None,
                         cancel: Optional[Callable[[], bool]] = None) -> "ServiceResult":
    """Resolve the kernel profile (explicit -> cache -> pakunoda -> vol3 dirs).

    pakunoda extraction takes ~15 s and maps the whole image; surfaces with a
    request/response cycle run this as a job. ``progress(stage, elapsed_s)`` /
    ``cancel()`` are forwarded to pakunoda; a cancel raises ``CapabilityError``
    with ``code="cancelled"``.
    """
    image = _image_file(image_path)
    sha = file_sha256(image)
    chain = _full_chain(_isf_file(isf), allow_pakunoda, progress, cancel)
    hit = chain.resolve(image, sha)
    return ServiceResult.ok({"image": str(image), "image_sha256": sha,
                             **_resolution_dict(hit, chain)})


def _view_kind(view: str, pid: Optional[int]) -> ViewKind:
    try:
        kind = ViewKind(view)
    except ValueError:
        choices = ", ".join(k.value for k in ViewKind)
        raise invalid_input(f"unknown view {view!r}; choose one of: {choices}",
                       "invalid_view") from None
    if kind is ViewKind.PROCESS and pid is None:
        raise invalid_input("a process view requires pid", "pid_required")
    if kind is not ViewKind.PROCESS and pid is not None:
        raise invalid_input(f"a {kind.value} view takes no pid", "pid_not_allowed")
    return kind


def _profile_for_view(image: Path, sha: str, isf: Optional[Path]) -> ProfileRef:
    chain = _cheap_chain(isf)
    try:
        return chain.resolve(image, sha).to_profile_ref()
    except CapabilityError as exc:
        raise CapabilityError(
            "no kernel profile is known for this image; run `memdiver image profile` "
            f"first (or pass isf). {exc.message}",
            category=ErrorCategory.PRECONDITION, code="profile_required",
            details=exc.details) from exc


def _check_profile_loads(descriptor: ViewDescriptor, target: Path) -> None:
    """Build the profiled view's context NOW (through the shared cache, so the work is
    reused by the first read): a profile vol3 cannot load refuses the descriptor with
    ``profile_build_failed`` + the implicated entries instead of failing every later read."""
    if descriptor.profile is None or descriptor.view is ViewKind.PHYSICAL:
        return
    try:
        _context_for(descriptor, target)
    except CapabilityError as exc:
        if exc.code != "profile_build_failed":
            raise
        label = f"{descriptor.profile.origin} {Path(str(descriptor.profile.isf)).name}"
        items = ", ".join(i["item"] for i in (exc.details or {}).get("implicated", [])[:8])
        raise CapabilityError(
            f"profile {label} cannot load yet" + (f": {items}" if items else "")
            + f" ({exc.message})", category=exc.category, code=exc.code,
            details=exc.details) from exc


def _slug(text: str) -> str:
    """A filename-safe fragment."""
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", str(text)).strip("-.") or "x"


def _variant_tag(kind: ViewKind, profile: Optional[ProfileRef],
                 paging: Optional[PagingSpec], draft_tag: Optional[str]) -> str:
    """Deterministic per-profile-variant name part ('' for the physical view)."""
    if kind is ViewKind.PHYSICAL:
        return ""
    if profile is None:
        pgd = paging.pgd_phys if paging is not None else None
        return "noprofile" + (f"-{int(pgd):x}" if pgd is not None else "")
    if draft_tag:
        return f"draft-{_slug(draft_tag)}"
    sha = profile.sha256 or file_sha256(Path(profile.isf))
    return f"isf-{sha[:8]}"


def _view_target(image: Path, kind: ViewKind, pid: Optional[int],
                 case_dir: Optional[str], out_path: Optional[str], *,
                 profile: Optional[ProfileRef] = None,
                 paging: Optional[PagingSpec] = None,
                 draft_tag: Optional[str] = None) -> Path:
    if out_path:
        target = Path(out_path).expanduser()
        if not target.name.endswith(SUFFIX) or target.name == SUFFIX:
            raise invalid_input(f"out_path must end in {SUFFIX}: {target}", "view_out_target")
        if "annotations" in target.resolve(strict=False).parts:
            raise invalid_input("out_path must not lie inside a case's annotations/",
                           "view_out_target")
        if target.exists() or target.is_symlink():
            raise invalid_input(f"out_path already exists (views never overwrite): {target}",
                           "view_out_exists")
        target.parent.mkdir(parents=True, exist_ok=True)
        return target
    from memdiver.analysis.case import Case
    case = Case.init(case_dir if case_dir else image.stem)
    views = case.dir / "views"
    views.mkdir(exist_ok=True)
    tag = _variant_tag(kind, profile, paging, draft_tag)
    if kind is ViewKind.PROCESS:
        name = f"{image.stem}.process.pid{pid}.{tag}"
    else:
        name = f"{image.stem}.{kind.value}" + (f".{tag}" if tag else "")
    return views / f"{name}{SUFFIX}"


def _discovered_paging(image: Path, paging: Optional[Dict[str, Any]]) -> PagingSpec:
    """Paging for a no-ISF kernel view: as given, or found by pakunoda (verified only)."""
    given = dict(paging or {})
    if given.get("pgd_phys") is not None:
        if not given.get("arch") and not given.get("format"):
            raise invalid_input("paging needs 'arch' (or an explicit 'format') with pgd_phys",
                           "paging_arch_required")
        spec = PagingSpec.from_dict(given)
        require_va_bits(spec)
        return spec
    from memdiver.app.tools_isf import isf_probe_result
    wanted_bits = given.get("va_bits")
    found = isf_probe_result(str(image), "page_table_root",
                             arch=str(given.get("arch") or "auto"),
                             params={"va_bits": wanted_bits} if wanted_bits else None).payload
    rows = found.get("rows") or []
    if not rows or not rows[0].get("verified"):
        raise CapabilityError(
            "pakunoda found no VERIFIED kernel page-table root in this image; pass "
            "paging={'pgd_phys': ..., 'arch': ...} explicitly",
            category=ErrorCategory.PRECONDITION, code="paging_root_not_found",
            details={"probe": {k: found.get(k) for k in ("arch", "rows", "warnings")}})
    root = rows[0]
    if wanted_bits and int(root["va_bits"]) != int(wanted_bits):
        raise CapabilityError(
            f"requested va_bits={wanted_bits} but the verified page-table root uses "
            f"va_bits={root['va_bits']}; pass pgd_phys explicitly to force this layout",
            category=ErrorCategory.PRECONDITION, code="paging_va_bits_mismatch",
            details={"requested": int(wanted_bits), "found": int(root["va_bits"])})
    return PagingSpec(root["pgd_phys"], found["arch"], root["va_bits"], root["page_size"],
                      str(given.get("endian", "little")), given.get("format"),
                      given.get("kernel_va_start"))


def _profile_choice(image: Path, sha: str, kind: ViewKind, isf: Optional[Path],
                    no_profile: bool, draft: Optional[str], draft_version: Optional[str],
                    case_dir: Optional[str],
                    draft_tag: Optional[Dict[str, str]] = None) -> Optional[ProfileRef]:
    if kind is ViewKind.PHYSICAL or no_profile:
        return None
    if draft:
        if isf is not None:
            raise invalid_input("pass either isf or draft, not both", "profile_conflict")
        if not case_dir:
            raise invalid_input("a draft profile needs case_dir", "draft_case_required")
        provider = DraftProvider(case_path(case_dir), draft, draft_version)
        hit = provider.resolve(image, sha)
        if hit is None:
            raise invalid_input(f"draft {draft!r} was not usable: {provider.last_reason}",
                           "draft_unusable")
        if draft_tag is not None:
            draft_tag["tag"] = f"{draft}-{str(hit.details.get('state_id', ''))[:8]}"
        return hit.to_profile_ref()
    return _profile_for_view(image, sha, isf)


def image_open_view_result(image_path: Optional[str], view: str, pid: Optional[int] = None,
                           isf: Optional[str] = None, case_dir: Optional[str] = None,
                           out_path: Optional[str] = None, *, no_profile: bool = False,
                           paging: Optional[Dict[str, Any]] = None,
                           draft: Optional[str] = None,
                           draft_version: Optional[str] = None,
                           view_path: Optional[str] = None,
                           source_read_roots: Optional[Sequence[str]] = None) -> "ServiceResult":
    """Write a ``.mdview`` descriptor for one view of the image; return its path.

    ``no_profile`` opens a KERNEL view without any ISF (plan T4.3): ``paging``
    supplies ``pgd_phys``/``arch``/... or, without ``pgd_phys``, pakunoda finds a
    verified root. ``draft`` (+ ``draft_version``, with ``case_dir``) uses an ISF
    draft from the case's analysis record as the profile. A process view
    opened from ``view_path`` inherits that kernel view's capture and profile.
    """
    kind = _view_kind(view, pid)
    if no_profile and kind is not ViewKind.KERNEL:
        raise invalid_input("no_profile applies to the kernel view only", "no_profile_view")
    if no_profile and (isf or draft):
        raise invalid_input("no_profile excludes isf and draft", "no_profile_conflict")
    draft_tag: Dict[str, str] = {}
    if view_path:
        if kind is not ViewKind.PROCESS or any((image_path, isf, no_profile, paging, draft, draft_version)):
            raise invalid_input("view_path opens a process view using the source descriptor's capture and profile",
                           "view_source_conflict")
        roots = [Path(path) for path in source_read_roots or ()]
        source_path, source = _read_descriptor(str(admit(view_path, roots)))
        if source.view is not ViewKind.KERNEL or source.profile is None:
            raise invalid_input("the source must be a profiled kernel view", "kernel_view_required")
        image = _image_file(str(admit(source.image_path(source_path), roots)))
        sha = file_sha256(image)
        if sha != source.image_sha256:
            raise invalid_input("the source descriptor's capture has changed", "view_capture_mismatch")
        stored_isf = source.isf_path(source_path)
        source_isf = _isf_file(str(admit(stored_isf, roots))) if stored_isf else None
        if source_isf is None:
            raise invalid_input("the source kernel view has no ISF", "kernel_view_required")
        if source.profile.sha256 and file_sha256(source_isf) != source.profile.sha256:
            raise invalid_input("the source descriptor's profile has changed", "view_profile_mismatch")
        profile = replace(source.profile, isf=str(source_isf))
        spec = source.paging
    else:
        if not image_path:
            raise invalid_input("an image_path or source view_path is required", "image_path_required")
        image = _image_file(image_path)
        isf_file = _isf_file(isf)
        sha = file_sha256(image)
        profile = _profile_choice(image, sha, kind, isf_file, no_profile, draft, draft_version,
                                  case_dir, draft_tag)
        spec = _discovered_paging(image, paging) if no_profile else (
            PagingSpec.from_dict(paging) if paging else None)
    descriptor = ViewDescriptor(str(image), sha, kind, pid=pid, profile=profile, paging=spec)
    target = _view_target(image, kind, pid, case_dir, out_path, profile=profile,
                          paging=spec, draft_tag=draft_tag.get("tag"))
    _check_profile_loads(descriptor, target)
    path = descriptor.write(target)
    return ServiceResult.ok({"view_path": str(path), "capture_id": descriptor.capture_id,
                             "descriptor": descriptor.to_dict()})


def _read_descriptor(view_path: str) -> "tuple[Path, ViewDescriptor]":
    path = require_file(view_path, param="view_path", label="view descriptor",
                        code="view_not_found")
    try:
        return path, ViewDescriptor.read(path)
    except (ValueError, KeyError, TypeError) as exc:
        raise invalid_input(f"not a valid .mdview descriptor: {path} ({exc})",
                       "invalid_view_descriptor") from exc


def _context_for(descriptor: ViewDescriptor, path: Path) -> ImageContext:
    """The cached ImageContext of a descriptor (same key as ``Vol3LayerSource``)."""
    isf = descriptor.isf_path(path)
    profile = descriptor.profile
    isf_sha = profile.sha256 if profile and profile.sha256 else (
        file_sha256(isf) if isf else None)
    paging = descriptor.paging
    return get_image_context(descriptor.image_path(path), descriptor.image_sha256, isf,
                             isf_sha, paging.va_bits if paging else None,
                             paging.pgd_phys if paging else None)


def _task_row(task: Any, capture_id: str, image_ctx: ImageContext) -> Dict[str, Any]:
    from volatility3.plugins.linux import pslist
    fields = pslist.PsList.get_task_fields(task)
    uid = fields.uid
    offset = image_ctx.canonical_kernel_va(int(fields.offset))
    return {"pid": int(fields.user_pid), "ppid": int(fields.user_ppid),
            "comm": str(fields.name), "uid": None if uid is None else int(uid),
            "has_mm": int(task.mm) != 0, "task_offset": offset,
            "location": {"space": "kernel_va", "value": offset,
                         "capture_id": capture_id}}


def _list_tasks(image_ctx: ImageContext, capture_id: str, limit: int) -> List[Dict[str, Any]]:
    from volatility3.plugins.linux import pslist
    rows: List[Dict[str, Any]] = []
    with image_ctx.lock:  # vol3 contexts are not thread-safe (see ImageContext.lock)
        for task in pslist.PsList.list_tasks(image_ctx.context, image_ctx.kernel.name):
            rows.append(_task_row(task, capture_id, image_ctx))
            if len(rows) >= limit:
                break
    return rows


def image_processes_result(view_path: str,
                           limit: int = DEFAULT_PROCESS_LIMIT) -> "ServiceResult":
    """The task list of a kernel or process view (``pslist``); never silently empty."""
    path, descriptor = _read_descriptor(view_path)
    if descriptor.view is ViewKind.PHYSICAL or descriptor.profile is None:
        raise invalid_input("listing processes needs a kernel or process view with a profile",
                       "kernel_view_required")
    if limit < 1:
        raise invalid_input("limit must be >= 1", "invalid_limit")
    rows = _list_tasks(_context_for(descriptor, path), descriptor.capture_id, limit)
    if not rows:
        raise CapabilityError("pslist returned no tasks — wrong profile or paging depth",
                              category=ErrorCategory.PRECONDITION, code="pslist_empty")
    return ServiceResult.ok({"view_path": str(path), "capture_id": descriptor.capture_id,
                             "row_source": "pslist", "count": len(rows), "processes": rows})


def _kernel_banner(image_ctx: ImageContext) -> str:
    """The ``linux_banner`` string read through the kernel layer ('' if unreadable)."""
    try:
        with image_ctx.lock:
            banner = image_ctx.kernel.object_from_symbol("linux_banner")
            return str(banner.cast("string", max_length=1024, errors="replace")).strip()
    except Exception:  # noqa: BLE001 - provenance only; extraction must not fail on it
        return ""


def _note_fields(descriptor: ViewDescriptor, meta: Dict[str, Any],
                 image_ctx: ImageContext) -> Dict[str, str]:
    layer = meta.get("layer", {})
    profile = descriptor.profile
    versions = _tool_versions()
    return {"image_sha256": descriptor.image_sha256,
            "isf_sha256": (profile.sha256 if profile else None) or "",
            "isf_origin": profile.origin if profile else "",
            "vol3": versions["volatility3"] or "", "pakunoda": versions["pakunoda"] or "",
            "pid": str(descriptor.pid), "comm": str(layer.get("comm", "")),
            "dtb": hex(layer["process_dtb"]) if "process_dtb" in layer else "",
            "banner": _kernel_banner(image_ctx)}


def _physical_ranges(image_ctx: ImageContext) -> List[Any]:
    from memdiver.core.image.adapters import physical_runs
    try:
        from memdiver.msl.types import PhysicalRange
    except ImportError as exc:  # pragma: no cover - defensive; the class ships in msl.types
        raise CapabilityError("this MemDiver build cannot write a physical memory map",
                              category=ErrorCategory.UNSUPPORTED) from exc
    with image_ctx.lock:
        layer = image_ctx.context.layers[image_ctx.physical_layer]
        runs = physical_runs(layer)
    return [PhysicalRange(run.start, run.end - 1, PHYSICAL_RANGE_LABEL) for run in runs]


def _extractor() -> Any:
    try:
        from memdiver.msl.image_extract import extract_process_to_msl
    except ImportError as exc:
        raise CapabilityError("image -> .msl extraction is not available in this build "
                              f"(memdiver.msl.image_extract: {exc})",
                              category=ErrorCategory.UNSUPPORTED,
                              code="extractor_unavailable") from exc
    return extract_process_to_msl


def _extract_payload(result: Any, view_path: Path, ranges: Sequence[Any]) -> Dict[str, Any]:
    """``ranges`` are the PhysicalRanges this call wrote (``ExtractResult`` only counts them)."""
    return {"view_path": str(view_path), "output_path": str(result.output_path),
            "pid": result.pid, "regions_written": result.regions_written,
            "modules_written": getattr(result, "modules_written", None),
            "skipped_vmas": getattr(result, "skipped_vmas", None),
            "captured_bytes": result.captured_bytes,
            "state_bytes": dict(result.state_bytes),
            "physical_ranges": [[r.start, r.end_inclusive, r.label] for r in ranges]}


def image_extract_process_result(view_path: str, out_path: str,
                                 share_pids: Optional[Sequence[int]] = None,
                                 threads: bool = False) -> "ServiceResult":
    """Extract the process of a process view into an ``.msl`` at ``out_path``.

    With a kernel profile the page share classes are appended as the ``.msl`` share-class
    block, relative to the process alone or to ``share_pids`` (its sibling group).
    With ``threads`` each thread's saved user registers are written as Thread Context
    blocks and the payload gains ``thread_contexts`` (their count).
    """
    from memdiver.core.dump_source import open_dump
    path, descriptor = _read_descriptor(view_path)
    if descriptor.view is not ViewKind.PROCESS:
        raise invalid_input("extraction needs a process view (use `image open --view process --pid N`)",
                       "process_view_required")
    if not out_path or not str(out_path).strip():
        raise invalid_input("out_path is required", "out_path_required")
    extract = _extractor()
    target = Path(out_path).expanduser()
    if not target.name.endswith(".msl") or target.name == ".msl":
        raise invalid_input(f"out_path must end in .msl: {target}", "out_path_target")
    if target.exists() or target.is_symlink():
        raise invalid_input(f"out_path already exists (extraction never overwrites): {target}",
                       "out_path_exists")
    target.parent.mkdir(parents=True, exist_ok=True)
    image_ctx = _context_for(descriptor, path)
    ranges = list(_physical_ranges(image_ctx) or ())
    with open_dump(path) as source:
        extra = _frame_classes_kwarg(image_ctx, source, descriptor.pid, share_pids)
        extra.update(_threads_kwarg(image_ctx, descriptor.pid, threads))
        result = extract(source, target,
                         note_fields=_note_fields(descriptor, source.metadata(), image_ctx),
                         physical_ranges=ranges, **extra)
    payload = _extract_payload(result, path, ranges)
    payload["share_classes"] = _share_class_summary(result, extra)
    if threads:
        payload["thread_contexts"] = getattr(result, "thread_contexts", 0)
    return ServiceResult.ok(payload)


def _threads_kwarg(image_ctx: ImageContext, pid: int, threads: bool) -> Dict[str, Any]:
    """``{"threads": [...]}`` (leader first) when asked for, else ``{}`` (default call)."""
    if not threads:
        return {}
    from memdiver.core.image.thread_regs import process_thread_contexts
    return {"threads": process_thread_contexts(image_ctx, int(pid))}


def _frame_classes_kwarg(image_ctx: ImageContext, source: Any, pid: int,
                         share_pids: Optional[Sequence[int]]) -> Dict[str, Any]:
    """``{"frame_classes": ...}`` when the image yields frame data, else ``{}``."""
    from memdiver.core.image.share_class_export import member_frame_classes
    classes = member_frame_classes(image_ctx, source, int(pid), share_pids)
    return {"frame_classes": classes} if classes is not None else {}


def _share_class_summary(result: Any, extra: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    classes = extra.get("frame_classes")
    if classes is None:
        return None
    return {"member_pids": list(classes.member_pids),
            "regions": getattr(result, "share_class_regions", 0)}


# --- sibling groups (plan S2: in-image differential) ---------------------------------------

#: Share classes reported per member next to the smaps-style totals.
_SHARE_CLASS_FIELDS = ("private_file_cow", "shared_lineage", "shared_file", "shmem")


def _profiled_context(image: Path, isf: Optional[str]) -> "tuple[ImageContext, ProfileRef]":
    """The cached kernel context of an image (explicit ISF or the cached profile)."""
    sha = file_sha256(image)
    profile = _profile_for_view(image, sha, _isf_file(isf))
    return get_image_context(image, sha, Path(profile.isf), profile.sha256), profile


def _member_accounting(result: Any, pid: int) -> Dict[str, Any]:
    """Post-mortem smaps of one member (bytes) + per-class bytes, private %, walk time."""
    from memdiver.core.image.page_sharing import private_ratio
    totals = result.accounting[pid]
    by_class = dict.fromkeys(_SHARE_CLASS_FIELDS, 0)
    for page in result.classification.pages:
        if page.member == pid and page.share_class in by_class:
            by_class[page.share_class] += page.length
    return {"rss": totals["rss"], "private_dirty": totals["private_dirty"],
            "private_clean": totals["private_clean"], "shared": totals["shared"],
            **by_class, "zero": totals["zero"], "swapped": totals["swapped"],
            "not_resident": totals["not_resident"], "smear": totals["smear_conflict"],
            "private_pct": round(100.0 * private_ratio(totals), 3),
            "walk_seconds": round(result.walk_seconds.get(pid, 0.0), 3)}


def _evidence_row(evidence: Any) -> Optional[Dict[str, Any]]:
    """What the fork-lineage evidence of one member looked like (no raw AT_RANDOM bytes:
    they seed the stack canary and pointer guard; the pair rows say same/diff)."""
    if evidence is None:
        return None
    from memdiver.vol3plugins.memdiver.sibling_shape import at_random_is_evidence
    at_random = None if evidence.at_random is None else \
        "present" if at_random_is_evidence(evidence.at_random) else "zero"
    return {"exe_file": hex(evidence.exe_file) if evidence.exe_file else None,
            "anon_vma_roots": len(evidence.anon_vma_roots or ()), "at_random": at_random,
            "open_files": len(evidence.files or ()), "sid": evidence.sid,
            "self_exec_id": evidence.self_exec_id, "parent_exec_id": evidence.parent_exec_id}


def _member_row(member: Any) -> Dict[str, Any]:
    facts = member.facts
    start_code, mmap_base, start_stack = facts.aslr
    return {"pid": facts.pid, "ppid": facts.ppid, "comm": facts.comm,
            "exe_path": facts.exe_path, "build_id": facts.build_id,
            "build_id_source": facts.build_id_source, "build_id_error": facts.build_id_error,
            "role": member.role, "analysed": member.analysed,
            "aslr": {"start_code": start_code, "mmap_base": mmap_base,
                     "start_stack": start_stack, "start_brk": facts.start_brk},
            "evidence": _evidence_row(facts.evidence),
            "accounting": None, "view_path": None}


def _group_row(group: Any) -> Dict[str, Any]:
    from memdiver.vol3plugins.memdiver.sibling_shape import verdict_row
    return {"identity_kind": group.identity_kind, "identity": group.identity,
            "family_root": group.family_root, "shape": group.shape,
            "pair_shapes": dict(group.pair_shapes), "layout_clusters": group.layout_clusters,
            "pairs": [verdict_row(v) for v in group.pairs],
            "analysis_pids": group.analysis_pids,
            "members": [_member_row(m) for m in group.members]}


def _account_group(image_ctx: ImageContext, row: Dict[str, Any]) -> float:
    """Classify the group's analysed members together (T1 within the group); seconds."""
    from memdiver.core.image.page_sharing import classify_processes
    started = time.perf_counter()
    result = classify_processes(image_ctx, row["analysis_pids"])
    for member in row["members"]:
        if member["pid"] in result.accounting:
            member["accounting"] = _member_accounting(result, member["pid"])
    return time.perf_counter() - started


def _open_member_views(image: Path, isf: Optional[str], case_dir: Optional[str],
                       row: Dict[str, Any]) -> None:
    for member in row["members"]:
        if member["analysed"]:
            member["view_path"] = image_open_view_result(
                str(image), "process", member["pid"], isf, case_dir).payload["view_path"]


def image_siblings_result(image_path: str, isf: Optional[str] = None,
                          comm: Optional[str] = None, min_members: int = 1,
                          include_parent: bool = False, accounting: bool = True,
                          open_views: bool = False, case_dir: Optional[str] = None,
                          split_families: bool = True) -> "ServiceResult":
    """Sibling groups of one image: instances of one binary that can stand in for N captures.

    Identity = ELF build-id (fallback exe path, then comm); one group per lineage family
    (``split_families``); shape ``forked``/``independent``/``mixed``/``conflict``/``single``
    from kernel evidence of fork lineage (the rule set the stock-vol plugin
    ``memdiver.page_sharing --group`` runs too; ``pairs`` says which evidence decided each
    member pair); role hints. The listener is listed but not analysed unless
    ``include_parent``. ``min_members`` (default 1) drops groups with fewer analysed
    members. ``accounting`` walks and
    classifies every analysed member's frames within its group (post-mortem smaps, bytes).
    ``open_views`` writes a process ``.mdview`` per analysed member (into ``case_dir``,
    default a case named after the image) and returns the paths.
    """
    from memdiver.core.image.siblings import discover_siblings
    if min_members < 1:
        raise invalid_input("min_members must be >= 1", "invalid_min_members")
    image = _image_file(image_path)
    image_ctx, profile = _profiled_context(image, isf)
    found = discover_siblings(image_ctx, comm=comm or None, min_members=min_members,
                              include_parent=include_parent, split_families=split_families)
    groups = [_group_row(g) for g in found.groups]
    accounting_seconds = sum(_account_group(image_ctx, row) for row in groups) \
        if accounting else 0.0
    if open_views:
        for row in groups:
            _open_member_views(image, isf, case_dir, row)
    return ServiceResult.ok({
        "image": str(image), "capture_id": file_sha256(image), "isf": profile.isf,
        "profile_origin": profile.origin, "comm": comm or None, "min_members": min_members,
        "include_parent": include_parent, "split_families": split_families,
        "tasks_examined": found.tasks_examined,
        "same_address_space": [{"pid": pid, "same_as": kept}
                               for pid, kept in sorted(found.same_address_space.items())],
        "count": len(groups), "groups": groups,
        "timings": {"discover_seconds": round(found.seconds, 3),
                    "accounting_seconds": round(accounting_seconds, 3)}})


__all__ = ["DEFAULT_PROCESS_LIMIT", "PROBE_BANNER_LIMIT", "image_probe_result",
           "image_profile_result", "image_open_view_result", "image_processes_result",
           "image_extract_process_result", "image_siblings_result"]
