"""Publish an artifact event when a worker registers an output file.

The registration helper calls the list's notification method.
The Web client can then display the artifact during the task.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Iterable, List, Tuple

logger = logging.getLogger("memdiver.app.pipeline.artifact_events")


class EmittingArtifactList(List[Dict[str, Any]]):
    """Store artifact descriptions and publish registration notifications.

    The registration helper calls :meth:`artifact_registered` after
    adding a description. The task result serializes this object as
    a plain list.
    """

    def __init__(self, ctx: Any, initial: Iterable[Dict[str, Any]] = ()) -> None:
        super().__init__(initial)
        self._ctx = ctx

    def artifact_registered(self, spec: Dict[str, Any]) -> None:
        """Copy the description into the event's artifact field."""
        self._ctx.emit("artifact", artifact=dict(spec))

    def __reduce__(self) -> Tuple[Any, Tuple[Any, ...]]:
        """Pickle as a PLAIN list.

        Load-bearing, not an optimisation. Every worker runner returns its
        artifacts inside ``{"artifacts": artifacts, ...}``, and that return
        value is pickled back to the parent by the ``ProcessPoolExecutor``.
        The default reduction would try to pickle ``self._ctx`` with it — and
        the WorkerContext holds an ``mp.Queue``, which raises when pickled
        outside of process inheritance. That would turn every successful run
        into a task failure at the very last moment.

        The parent only ever wants the data, so hand it a list.
        """
        return (list, (list(self),))


__all__ = ["EmittingArtifactList"]
