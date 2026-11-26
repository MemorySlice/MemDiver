"""Convert validated API requests to analysis inputs.

Use :func:`to_analyze_request` and :func:`to_batch_request` to build
core dataclasses and run their validation. Use :func:`analyze_run_params`
and :func:`batch_run_params` to build serializable task inputs. The
background worker validates directories when it receives those inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Union

from memdiver.api.models import (
    AnalyzeRequestAPI,
    BatchJobDTO,
    BatchRunRequest,
    ScanRequest as ScanRequestAPI,
)
from memdiver.core.input_schemas import AnalyzeRequest, BatchRequest, ScanRequest

# Both AnalyzeRequestAPI (the ``/run`` body) and BatchJobDTO (one batch job)
# expose the identical set of analysis fields, so a single converter serves
# both via attribute access.
AnalyzeLike = Union[AnalyzeRequestAPI, BatchJobDTO]


def to_analyze_request(model: AnalyzeLike) -> AnalyzeRequest:
    """Build and validate an analysis request from the API model.

    Convert the library directories to paths and map ``force_memory`` to
    ``force``. The template is resolved by the server. Use
    :func:`analyze_run_params` to defer directory validation to a worker.
    """
    return AnalyzeRequest(
        library_dirs=[Path(d) for d in model.library_dirs],
        phase=model.phase,
        protocol_version=model.protocol_version,
        keylog_filename=model.keylog_filename,
        template_name=model.template_name,
        max_runs=model.max_runs,
        normalize=model.normalize,
        expand_keys=model.expand_keys,
        algorithms=model.algorithms,
        # Wire ``force_memory`` -> core ``force`` (BatchJobDTO has no such
        # field, hence the getattr default).
        force=bool(getattr(model, "force_memory", False)),
    )


def to_batch_request(model: BatchRunRequest) -> BatchRequest:
    """Build and validate a core batch request from the API jobs.

    The runner manages worker concurrency separately.
    """
    return BatchRequest(
        jobs=[to_analyze_request(job) for job in model.jobs],
        output_format=model.output_format,
    )


def to_scan_request(model: ScanRequestAPI) -> ScanRequest:
    """Build and validate a core scan request.

    Convert the API's ``root`` to ``dataset_root``, which must be an existing
    directory.
    """
    return ScanRequest(
        dataset_root=Path(model.root),
        keylog_filename=model.keylog_filename,
        protocols=model.protocols,
    )


def analyze_run_params(model: AnalyzeRequestAPI, *, task_root: str) -> Dict[str, Any]:
    """Build serializable inputs for the analysis worker.

    The worker validates the directories.
    """
    return {
        "task_root": task_root,
        "library_dirs": list(model.library_dirs),
        "phase": model.phase,
        "protocol_version": model.protocol_version,
        "keylog_filename": model.keylog_filename,
        "template_name": model.template_name,
        "max_runs": model.max_runs,
        "normalize": model.normalize,
        "expand_keys": model.expand_keys,
        "algorithms": model.algorithms,
        # Task-param key is ``force_memory`` (the runner maps it to the core
        # ``AnalyzeRequest.force``); see the drift test's rename map.
        "force_memory": model.force_memory,
    }


def batch_run_params(model: BatchRunRequest, *, task_root: str) -> Dict[str, Any]:
    """Build serializable inputs for the batch worker, including its worker count.

    The worker validates each job's directories.
    """
    return {
        "task_root": task_root,
        "jobs": [job.model_dump() for job in model.jobs],
        "output_format": model.output_format,
        "workers": model.workers,
    }
