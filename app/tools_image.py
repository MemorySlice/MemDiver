"""Inspect full-memory images and extract their process address spaces.

The image services return a :class:`ServiceResult` with a JSON-compatible
payload. Invalid input raises :class:`CapabilityError`. Volatility 3 and
pakunoda load when needed from the optional ``memdiver[image]`` extra.

A probe can read the whole image when it scans for kernel banners. Profile
resolution can run pakunoda. Opening a view can hash the entire image on its
first use. Process extraction walks the process memory areas. REST and MCP
can submit these longer operations as background jobs.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from memdiver.analysis.case import case_path
from memdiver.core.address import parse_address
from memdiver.core.image.context import (
    ImageContext,
    cache_dir,
    file_sha256,
    get_image_context,
    require_volatility3,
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
from memdiver.core.image.isf_os import isf_os_family, validate_isf_file
from memdiver.core.image.pakunoda_view import require_va_bits
from memdiver.core.image.staging import staged_image
from memdiver.core.image.view_descriptor import (
    SUFFIX,
    PagingSpec,
    ProfileRef,
    ViewDescriptor,
    ViewKind,
    read_view_descriptor,
    require_address_space,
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
            "origin": hit.origin, "os_family": isf_os_family(Path(hit.isf_path)),
            "banner": hit.banner, "details": hit.details,
            "attempts": [list(a) for a in chain.attempts]}


def _cheap_chain(isf: Optional[Path]) -> ProfileChain:
    """Explicit + cache providers only: never pakunoda, never a raw banner scan."""
    return ProfileChain([ExplicitProvider(isf), CacheProvider()])


def _probe_profile(image: Path, isf: Optional[Path], *, validate_isf: bool = False) -> Dict[str, Any]:
    if validate_isf:
        if isf is None:
            raise invalid_input("Supply an ISF file to validate", "isf_required")
        validate_isf_file(isf)
        explicit_only = ProfileChain([ExplicitProvider(isf)])
        return _resolution_dict(explicit_only.resolve(image, ""), explicit_only)

    sha = _known_sha256(image)
    if sha is None and isf is not None:
        sha = ""   # the explicit provider never looks at the hash
    if sha is None:
        return {"status": "unknown",
                "reason": "image not hashed yet; run `image profile` or `image open` (both build it)"}
    chain = _cheap_chain(isf)
    try:
        return _resolution_dict(chain.resolve(image, sha), chain)
    except CapabilityError:
        return {"status": "missing", "attempts": [list(a) for a in chain.attempts]}


def image_probe_result(image_path: str, banners: bool = False,
                       isf: Optional[str] = None, *, validate_isf: bool = False) -> "ServiceResult":
    """Report file size, physical layers, and cached profile status.

    Set *banners* to scan the image for Linux banners. The probe reports a
    cached image hash if one is available. It does not build a profile or
    calculate a new image hash. With *validate_isf*, require a readable ISF
    at the supplied path and check its document structure.
    """
    image = _image_file(image_path)
    isf_file = _isf_file(isf)
    profile = _probe_profile(image, isf_file, validate_isf=validate_isf)
    image_ctx = ImageContext.build(image, None)
    payload: Dict[str, Any] = {
        "image": str(image), "size": image.stat().st_size,
        "physical_layer_chain": image_ctx.describe()["physical_layer_chain"],
        "image_sha256": _known_sha256(image),
        "profile": profile, "versions": _tool_versions()}
    if banners:
        with staged_image(image) as physical:
            payload["banners"] = [banner.decode("utf-8", errors="replace")
                                  for banner in plausible_banners_first(
                                      scan_linux_banners(physical, PROBE_BANNER_LIMIT))]
    return ServiceResult.ok(payload)


def _full_chain(isf: Optional[Path], allow_pakunoda: bool,
                progress: Optional[Callable[[str, float], None]] = None,
                cancel: Optional[Callable[[], bool]] = None) -> ProfileChain:
    chain = default_chain(isf, progress=progress, cancel=cancel)
    if not allow_pakunoda:
        chain.providers = [p for p in chain.providers if p.name != "pakunoda"]
    return chain


def _resolve_staged(chain: ProfileChain, image: Path, sha: str) -> ProfileResolution:
    """Run *chain* over the image's physical (decompressed/staged) bytes."""
    with staged_image(image) as physical:
        return chain.resolve(physical, sha)


def image_profile_result(image_path: str, isf: Optional[str] = None,
                         allow_pakunoda: bool = True,
                         progress: Optional[Callable[[str, float], None]] = None,
                         cancel: Optional[Callable[[], bool]] = None) -> "ServiceResult":
    """Resolve a kernel profile from the explicit ISF, cache, pakunoda, or Volatility 3 directories.

    Pakunoda can read the entire image. The optional callbacks report
    ``progress(stage, elapsed_s)`` and check for cancellation. Cancellation
    raises :class:`CapabilityError` with code ``cancelled``.
    """
    image = _image_file(image_path)
    sha = file_sha256(image)
    chain = _full_chain(_isf_file(isf), allow_pakunoda, progress, cancel)
    hit = _resolve_staged(chain, image, sha)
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


def _profile_build_failed(exc: CapabilityError) -> CapabilityError:
    return CapabilityError(
        f"kernel profile build failed: {exc.message}",
        category=ErrorCategory.PRECONDITION, code="profile_required",
        details={**(exc.details or {}), "build_failed": True})


def _profile_for_view(image: Path, sha: str, isf: Optional[Path], build: bool = False,
                      progress: Optional[Callable[[str, float], None]] = None) -> ProfileRef:
    """The profile a view opens with.

    The cheap chain (explicit + cache) by default. With *build* the full chain
    runs (pakunoda, which caches its ISF; then vol3 symbol dirs) so one call
    both builds and uses the profile.
    """
    if build:
        try:
            return _resolve_staged(_full_chain(isf, True, progress), image, sha).to_profile_ref()
        except CapabilityError as exc:
            raise _profile_build_failed(exc) from exc
    chain = _cheap_chain(isf)
    try:
        return chain.resolve(image, sha).to_profile_ref()
    except CapabilityError as exc:
        raise CapabilityError(
            "no kernel profile is known for this image; run `memdiver image profile` "
            f"first (or pass isf; a Windows image needs its kernel ISF, e.g. "
            f"windows/ntkrnlmp.pdb/<GUID>-<age>.json.xz, passed as isf). {exc.message}",
            category=ErrorCategory.PRECONDITION, code="profile_required",
            details=exc.details) from exc


def _check_profile_loads(descriptor: ViewDescriptor, target: Path) -> None:
    """Build and cache the profiled view's context before writing its descriptor.

    Raise ``profile_build_failed`` with any implicated entries if Volatility 3
    cannot load the profile.
    """
    if descriptor.profile is None or descriptor.view in (ViewKind.PHYSICAL, ViewKind.IMAGE):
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


def _case_views_dir(image: Path, case_dir: Optional[str]) -> Path:
    """The ``views/`` directory of *case_dir*, else of the image-named case (created)."""
    from memdiver.analysis.case import Case
    views = Case.init(case_dir if case_dir else image.stem).dir / "views"
    views.mkdir(exist_ok=True)
    return views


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
    views = _case_views_dir(image, case_dir)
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
    with staged_image(image) as physical:
        found = isf_probe_result(str(physical), "page_table_root",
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
                    draft_tag: Optional[Dict[str, str]] = None,
                    build: bool = False,
                    progress: Optional[Callable[[str, float], None]] = None) -> Optional[ProfileRef]:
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
    return _profile_for_view(image, sha, isf, build, progress)


def image_open_view_result(image_path: Optional[str], view: str, pid: Optional[int] = None,
                           isf: Optional[str] = None, case_dir: Optional[str] = None,
                           out_path: Optional[str] = None, *, no_profile: bool = False,
                           paging: Optional[Dict[str, Any]] = None,
                           draft: Optional[str] = None,
                           draft_version: Optional[str] = None,
                           view_path: Optional[str] = None,
                           source_read_roots: Optional[Sequence[str]] = None,
                           build_profile: bool = False,
                           progress: Optional[Callable[[str, float], None]] = None) -> "ServiceResult":
    """Write a ``.mdview`` descriptor for one view of the image; return its path.

    ``build_profile`` resolves a missing profile with the full chain (pakunoda,
    then vol3 symbol dirs) and uses it in the same call; the default only reads
    an explicit or cached profile (the web UI builds it in a separate job).

    ``view='image'`` writes the image plus its profile (any OS, e.g. a Windows
    ISF) without building an in-process context: Volatility 3 plugins run on
    it as a ``vol`` subprocess (exec-view); MemDiver never pages it itself.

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
    if kind is ViewKind.IMAGE and paging:
        raise invalid_input("an image view has no paging (it is read by vol subprocesses only)",
                            "image_view_paging")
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
        if kind is not ViewKind.IMAGE and not no_profile:
            require_volatility3()
        sha = file_sha256(image)
        profile = _profile_choice(image, sha, kind, isf_file, no_profile, draft, draft_version,
                                  case_dir, draft_tag, build_profile, progress)
        spec = _discovered_paging(image, paging) if no_profile else (
            PagingSpec.from_dict(paging) if paging else None)
    descriptor = ViewDescriptor(str(image), sha, kind, pid=pid, profile=profile, paging=spec)
    target = _view_target(image, kind, pid, case_dir, out_path, profile=profile,
                          paging=spec, draft_tag=draft_tag.get("tag"))
    _check_profile_loads(descriptor, target)
    path = descriptor.write(target)
    return ServiceResult.ok({"view_path": str(path), "capture_id": descriptor.capture_id,
                             "descriptor": descriptor.to_dict()})


#: Re-export: the reader lives in core so the domain layer can use it without
#: importing up into app/ (callers and tests still use this name).
_read_descriptor = read_view_descriptor


def _context_for(descriptor: ViewDescriptor, path: Path) -> ImageContext:
    """The cached ImageContext of a descriptor (same key as ``Vol3LayerSource``).

    Same computation as :func:`memdiver.core.image.context.image_context_for`,
    kept here because it resolves ``get_image_context``/``file_sha256`` through
    this module (the seam the app-layer tests patch).
    """
    require_address_space(descriptor)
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
    """List tasks from a profiled kernel or process view with ``pslist``.

    Return up to *limit* tasks. An empty task list raises the
    ``pslist_empty`` precondition error.
    """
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


def image_banner_result(view_path: str, admit_read: Callable[[Any], Path]) -> "ServiceResult":
    """Read the banner at the profiled kernel's own symbol address."""
    from memdiver.app.view_admission import admit_view_files

    path, descriptor = admit_view_files(view_path, admit_read, address_space=False)
    if descriptor.view is not ViewKind.KERNEL or descriptor.profile is None:
        return ServiceResult.ok({"banner": None})
    if file_sha256(descriptor.image_path(path)) != descriptor.image_sha256:
        raise invalid_input("The image changed after this view was created.", "view_capture_mismatch")
    isf = descriptor.isf_path(path)
    if isf is not None and descriptor.profile.sha256 and file_sha256(isf) != descriptor.profile.sha256:
        raise invalid_input("The profile changed after this view was created.", "view_profile_mismatch")
    image_ctx = _context_for(descriptor, path)
    with image_ctx.lock:
        kernel = image_ctx.kernel
        if not kernel.has_symbol("linux_banner"):
            return ServiceResult.ok({"banner": None})
        address = image_ctx.canonical_kernel_va(kernel.get_absolute_symbol_address("linux_banner"))
        raw = _read_banner_bytes(image_ctx.context.layers[kernel.layer_name], address)
    if not raw:
        return ServiceResult.ok({"banner": None})
    return ServiceResult.ok({
        "banner": raw.decode("utf-8", errors="replace").strip(),
        "length": len(raw),
        "location": {"space": "kernel_va", "value": hex(address), "capture_id": descriptor.capture_id},
    })


def _read_banner_bytes(layer: Any, address: int) -> bytes:
    """Read a terminated banner without asking for bytes beyond its captured pages."""
    from volatility3.framework.exceptions import InvalidAddressException

    result = bytearray()
    while len(result) < 1024:
        position = address + len(result)
        length = min(1024 - len(result), 4096 - position % 4096)
        try:
            data, terminator, _ = layer.read(position, length, pad=False).partition(b"\0")
        except InvalidAddressException:
            break
        result.extend(data)
        if terminator:
            return bytes(result) if result.startswith(b"Linux version ") else b""
        if len(data) != length:
            break
    return b""


def image_process_source_result(view_path: str, limit: int, source: str) -> "ServiceResult":
    """Read an alternate Linux process inventory through the bounded plugin runner."""
    from memdiver.app.tools_vol3 import vol3_run_result

    if limit < 1:
        raise invalid_input("limit must be >= 1", "invalid_limit")
    path, descriptor = _read_descriptor(view_path)
    if descriptor.view is ViewKind.PHYSICAL or descriptor.profile is None:
        raise invalid_input("listing processes needs a kernel or process view with a profile",
                            "kernel_view_required")
    plugins = {"pstree": "linux.pstree.PsTree", "psscan": "linux.psscan.PsScan",
               "pidhashtable": "linux.pidhashtable.PIDHashTable"}
    limit = min(limit, DEFAULT_PROCESS_LIMIT)
    output = vol3_run_result(str(path), plugins[source], limit=limit, max_rows=limit,
                             timeout_s=30).payload
    columns = [column["name"].casefold() for column in output["columns"]]
    offset_column = next(
        (column for column in output["columns"]
         if column["name"].casefold() in {"offset", "offset (v)", "offset (p)"}
         and column.get("space") in {"kernel_va", "physical"}),
        None,
    )
    processes = []
    seen = set()
    for row in output["rows"]:
        fields = dict(zip(columns, row["values"]))
        pid = fields.get("pid")
        if not isinstance(pid, int) or pid in seen or fields.get("tid", pid) != pid:
            continue
        seen.add(pid)
        offset = fields.get(offset_column["name"].casefold()) if offset_column else None
        location = ({"space": offset_column["space"], "value": offset,
                     "capture_id": descriptor.capture_id}
                    if offset_column and type(offset) is int and offset >= 0 else None)
        processes.append({"pid": pid, "ppid": fields.get("ppid"),
                          "comm": fields.get("comm") or str(pid), "uid": fields.get("uid"),
                          "has_mm": None, "task_offset": offset if location else None,
                          "location": location})
    return ServiceResult.ok({"view_path": str(path), "capture_id": descriptor.capture_id,
                             "row_source": source, "count": len(processes), "processes": processes,
                             "truncated": output["truncated"], "stop_reason": output["stop_reason"]})


def _translate_inputs(view_path: str, admit_read: Optional[Callable[[Any], Path]]
                      ) -> "tuple[Path, ViewDescriptor]":
    if admit_read is None:
        return _read_descriptor(view_path)
    from memdiver.app.view_admission import admit_view_files
    return admit_view_files(view_path, admit_read)


def _translate_start(target: Any, va: Any, length: int, offset: Optional[int],
                     coordinate: Optional[str]) -> "tuple[int, int]":
    """The ``(va, length)`` to translate: an address, or a hex-view ``offset`` in ``coordinate``."""
    from memdiver.core.image.translate import check_range, view_range_to_address
    if (va is None) == (coordinate is None) or (coordinate is None) != (offset is None):
        raise invalid_input("give either va, or offset with coordinate", "invalid_translate_address")
    if coordinate is None or offset is None:
        address = parse_address(va, "invalid_translate_address", "va")
    else:
        check_range(0, length)
        address, length = view_range_to_address(target.adapter, coordinate, offset, length,
                                                target.index)
    check_range(address, length)
    return address, length


def image_translate_result(view_path: str, va: Any = None, length: int = 1,
                           admit_read: Optional[Callable[[Any], Path]] = None, *,
                           offset: Optional[int] = None,
                           coordinate: Optional[str] = None) -> "ServiceResult":
    """Translate a virtual range of a view to physical addresses and image-file offsets.

    Uses the view's own page-table walk (process, kernel with or without a
    profile; the identity for a physical view). The range starts at ``va``, or
    at a hex-view ``offset`` in ``coordinate`` (``"va"`` / ``"vas"``), mapped
    server-side with the run index the hex view reads. Addresses in the result
    are hex strings; ``length`` is capped at ``MAX_TRANSLATE_LENGTH``. A sandboxed
    surface passes *admit_read*: the view AND the image/ISF it names must pass it.
    """
    from memdiver.core.image.staging import is_image_archive
    from memdiver.core.image.translate import (
        translate_view_range, translation_target, unmapped_stretches)

    if coordinate is None:
        _translate_start(None, va, length, offset, coordinate)   # refuse bad input before any I/O
    path, descriptor = _translate_inputs(view_path, admit_read)
    image_ctx = _context_for(descriptor, path)
    target = translation_target(path, image_ctx, descriptor)
    address, length = _translate_start(target, va, length, offset, coordinate)
    fragments = translate_view_range(image_ctx, target.adapter, address, length)
    first = fragments[0].to_dict()
    image = descriptor.image_path(path)
    origin = {} if coordinate is None else {"coordinate": coordinate, "offset": offset}
    return ServiceResult.ok({
        "view_path": str(path), "view": descriptor.view.value, "pid": descriptor.pid,
        "capture_id": descriptor.capture_id, "image_path": str(image),
        "image_offset_basis": "decompressed" if is_image_archive(image) else "file",
        "va": hex(address), "length": length, **origin,
        **{key: first[key] for key in ("pa", "image_offset", "page_size", "present",
                                                 "captured")},
        "fragments": [frag.to_dict() for frag in fragments],
        "unmapped": unmapped_stretches(fragments)})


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
                                 threads: bool = False,
                                 checkpoint: Optional[Callable[[], None]] = None) -> "ServiceResult":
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
        if checkpoint:
            extra["checkpoint"] = checkpoint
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


def _profiled_context(image: Path, isf: Optional[str],
                      read_roots: Optional[List[Path]] = None) -> "tuple[ImageContext, ProfileRef]":
    """The cached kernel context of an image (explicit ISF or the cached profile)."""
    sha = file_sha256(image)
    profile = _profile_for_view(image, sha, _isf_file(isf))
    profile_path = Path(profile.isf)
    if read_roots is not None:
        profile_path = admit(profile_path, read_roots)
    return get_image_context(image, sha, profile_path, profile.sha256), profile


def _process_page_availability(context: ImageContext, pid: int) -> Dict[str, int]:
    from memdiver.core.image.adapters import ProcessAdapter
    from memdiver.core.image.run_index import RunState

    adapter = ProcessAdapter(context, pid)
    counts = {state.value: 0 for state in RunState}
    try:
        for run in adapter.runs():
            counts[run.state.value] += run.length
    finally:
        adapter.close()
    return counts


def image_capture_folder_result(
    path: str, *, isf: Optional[str] = None, process_name: Optional[str] = None,
    binary_path: Optional[str] = None, include_ambiguous: bool = False,
    read_roots: Optional[List[str]] = None, progress: Optional[Callable[[float, str], None]] = None,
    cancel: Optional[Callable[[], bool]] = None,
) -> "ServiceResult":
    """List the memory images in a folder and check each image independently.

    Supply *isf* to check a kernel profile across the images. Supply
    *process_name* to list matching PIDs. An optional *binary_path* limits
    this to processes with that executable path. Report page availability
    when the executable path identifies exactly one PID.
    """
    from memdiver.core.image.capture_folder import capture_images

    folder = Path(path).expanduser().resolve()
    if not folder.is_dir():
        raise invalid_input("Capture folder does not exist", "capture_folder_required")
    roots = [Path(root) for root in read_roots] if read_roots is not None else None
    if roots is not None:
        admit(folder, roots)
        if isf:
            admit(isf, roots)
    if binary_path and not process_name:
        raise invalid_input("A binary path needs a process name", "capture_process_name_required")
    images, truncated = capture_images(folder, include_ambiguous=include_ambiguous)
    captures: List[Dict[str, Any]] = []
    for index, image in enumerate(images):
        if cancel and cancel():
            raise CapabilityError("Capture folder check cancelled", category=ErrorCategory.PRECONDITION,
                                  code="cancelled")
        if progress:
            progress(index / len(images), image.name)
        entry: Dict[str, Any] = {"path": str(image), "size": None, "mtime_ns": None, "profile_sha256": None,
                                 "banner": None, "pids": [], "page_availability": None, "error": None}
        captures.append(entry)
        try:
            if roots is not None:
                image = admit(image, roots)
            stat = image.stat()
            entry["size"] = stat.st_size
            entry["mtime_ns"] = str(stat.st_mtime_ns)
            if isf or process_name:
                from memdiver.core.image.siblings import collect_task_facts

                context, profile = _profiled_context(image, isf, roots)
                entry["profile_sha256"] = profile.sha256 or file_sha256(Path(profile.isf))
                entry["banner"] = _kernel_banner(context) or None
                if not _list_tasks(context, "", 1):
                    raise invalid_input("Kernel profile returned no tasks", "pslist_empty")
                if process_name:
                    facts, _, duplicate_pids = collect_task_facts(context, comm=process_name)
                    entry["pids"] = [task.pid for task in facts if task.comm == process_name
                                     and (not binary_path or task.exe_path == binary_path)]
                    entry["pids"] += [pid for pid, kept in duplicate_pids.items() if kept in entry["pids"]]
                    if binary_path and len(entry["pids"]) == 1:
                        entry["page_availability"] = _process_page_availability(context, entry["pids"][0])
        except CapabilityError as exc:
            entry["error"] = exc.message
        except Exception as exc:  # A bad capture must not discard the rest of the inventory.
            entry["error"] = str(exc) or type(exc).__name__

    hashes = {entry["profile_sha256"] for entry in captures}
    banners = {entry["banner"] for entry in captures if entry["banner"]}
    checked = bool(isf or process_name)
    compatible = (bool(captures) and not truncated and len(hashes) == 1 and None not in hashes
                  and len(banners) <= 1 and not any(entry["error"] for entry in captures))
    unique_process = compatible and all(len(entry["pids"]) == 1 for entry in captures)
    return ServiceResult.ok({"path": str(folder), "captures": captures, "truncated": truncated,
                             "profile_compatible": compatible if checked else None,
                             "target_unambiguous": unique_process if process_name else None})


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
    """Summarize the member's fork-lineage evidence.

    The response reports whether random data was available. Pair
    comparisons report agreement and omit the raw random bytes.
    """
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
           "image_translate_result",
           "image_extract_process_result", "image_siblings_result"]
