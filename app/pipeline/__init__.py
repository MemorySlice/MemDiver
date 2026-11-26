"""Expose worker entry points and stage registration for analysis jobs.

The task manager resolves a worker by the dotted path of its submodule.
The package also exports the pipeline stage registry.
"""

from memdiver.app.pipeline.pipeline_runner import (
    STAGE_ENTRY_POINT_GROUP,
    Stage,
    get_pipeline_stages,
    register_stage,
    run_auto_floor_stage,
    run_pipeline,
)

__all__ = [
    "STAGE_ENTRY_POINT_GROUP",
    "Stage",
    "get_pipeline_stages",
    "register_stage",
    "run_auto_floor_stage",
    "run_pipeline",
]
