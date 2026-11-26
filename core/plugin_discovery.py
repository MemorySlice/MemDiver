"""Discover plugins in modules and installed package entry points.

Construct subclass-based plugins for the algorithm and KDF registries.
Load modules or call registration functions for registries that use
explicit registration.
"""

import importlib.metadata
import logging
from types import ModuleType
from typing import Iterable, List, Type, TypeVar

logger = logging.getLogger("memdiver.core.plugin_discovery")

T = TypeVar("T")


def _instantiate(cls: Type[T], label: str, isolate_failures: bool):
    """Instantiate *cls*, isolating failures when *isolate_failures* is set."""
    try:
        return cls()
    except Exception:
        if not isolate_failures:
            raise
        # A single plugin whose __init__ raises must not abort discovery of
        # all the others; log and skip it.
        logger.warning(
            "Skipping plugin %s: instantiation failed", label, exc_info=True
        )
        return None


def discover_subclasses(
    modules: Iterable[ModuleType],
    base_class: Type[T],
    *,
    name_attr: str = "name",
    isolate_failures: bool = True,
) -> List[T]:
    """Instantiate named subclasses of *base_class* found in *modules*.

    Scan in module order and then attribute order. A candidate must have
    a truthy *name_attr* and differ from the base class. By default, a
    constructor failure is logged and skipped. Set *isolate_failures*
    to false to propagate that failure.
    """
    instances: List[T] = []
    for mod in modules:
        for attr_name in dir(mod):
            attr = getattr(mod, attr_name)
            if not (
                isinstance(attr, type)
                and issubclass(attr, base_class)
                and attr is not base_class
                and getattr(attr, name_attr, None)
            ):
                continue
            label = f"{getattr(mod, '__name__', mod)}.{attr_name}"
            instance = _instantiate(attr, label, isolate_failures)
            if instance is not None:
                instances.append(instance)
    return instances


def _select_entry_points(group: str):
    """Return entry points for *group* across importlib.metadata API versions."""
    try:
        eps = importlib.metadata.entry_points()
    except Exception:  # pragma: no cover - metadata backend failure
        return []

    select = getattr(eps, "select", None)
    if callable(select):  # importlib.metadata >= 3.10 (Python 3.10+)
        return list(select(group=group))
    try:  # older mapping-style API
        return list(eps.get(group, []))  # type: ignore[attr-defined]
    except AttributeError:  # pragma: no cover - unexpected backend
        return []


def discover_entry_point_subclasses(
    group: str,
    base_class: Type[T],
    *,
    name_attr: str = "name",
    isolate_failures: bool = True,
) -> List[T]:
    """Instantiate plugins from installed entry points in *group*.

    An entry point can name a module to scan or name a subclass directly.
    Load failures are logged and skipped. *isolate_failures* controls
    whether constructor failures are skipped or propagated.
    """
    instances: List[T] = []
    for ep in _select_entry_points(group):
        try:
            obj = ep.load()
        except Exception:
            logger.warning(
                "Failed to load entry point %r in group %s",
                getattr(ep, "name", ep), group, exc_info=True,
            )
            continue

        if isinstance(obj, ModuleType):
            instances.extend(
                discover_subclasses(
                    [obj], base_class,
                    name_attr=name_attr, isolate_failures=isolate_failures,
                )
            )
        elif (
            isinstance(obj, type)
            and issubclass(obj, base_class)
            and obj is not base_class
            and getattr(obj, name_attr, None)
        ):
            instance = _instantiate(obj, getattr(ep, "name", str(obj)), isolate_failures)
            if instance is not None:
                instances.append(instance)
        else:
            logger.warning(
                "Entry point %r in group %s did not resolve to a %s subclass",
                getattr(ep, "name", ep), group, base_class.__name__,
            )
    return instances


def load_entry_point_registrations(group: str) -> int:
    """Load entry points that register plugins and count successful loads.

    A module can register its plugins during import. A callable is
    called without arguments. Skip entries that fail to load or run
    and entries that provide neither form. The return value counts
    successful entry points, regardless of how many plugins each registers.
    """
    loaded = 0
    for ep in _select_entry_points(group):
        try:
            obj = ep.load()
        except Exception:
            logger.warning(
                "Failed to load entry point %r in group %s",
                getattr(ep, "name", ep), group, exc_info=True,
            )
            continue

        if isinstance(obj, ModuleType):
            # Importing the module (done by .load()) already ran its
            # register-call side effects; nothing more to do.
            loaded += 1
        elif callable(obj):
            try:
                obj()
            except Exception:
                logger.warning(
                    "Entry point %r in group %s raised on invocation",
                    getattr(ep, "name", ep), group, exc_info=True,
                )
                continue
            loaded += 1
        else:
            logger.warning(
                "Entry point %r in group %s resolved to neither a module "
                "nor a callable; skipping",
                getattr(ep, "name", ep), group,
            )
    return loaded
