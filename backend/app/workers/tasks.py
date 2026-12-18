"""Background job dispatch.

``inline`` (default for development and tests) runs jobs in a bounded thread
pool inside the API process. ``celery`` sends them to isolated worker
containers through Redis; the worker image holds the cloud SDKs and is the
only place credentials are unsealed in production.

Jobs carry only object ids, never credentials or scan data.
"""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor

from ..config import get_settings

log = logging.getLogger(__name__)
_pool: ThreadPoolExecutor | None = None
JOBS = {"assessment": "cloudsec.run_assessment", "discovery": "cloudsec.run_discovery",
        "external": "cloudsec.run_external"}


def _run(kind: str, obj_id: str) -> str:
    if kind == "assessment":
        from ..core.engine import run_assessment
        return run_assessment(obj_id)
    if kind == "discovery":
        from ..discovery.engine import run_discovery
        return run_discovery(obj_id)
    if kind == "external":
        from ..discovery.external import run_external_assessment
        return run_external_assessment(obj_id)
    raise ValueError(kind)


def _safe_run(kind: str, obj_id: str) -> None:
    try:
        _run(kind, obj_id)
    except Exception:  # noqa: BLE001  (each runner records its own failure state)
        log.exception("job %s %s crashed", kind, obj_id)


def dispatch(kind: str, obj_id: str) -> None:
    if kind not in JOBS:
        raise ValueError(f"unknown job kind {kind}")
    s = get_settings()
    if s.task_backend == "celery":
        from .celery_app import app
        app.send_task(JOBS[kind], args=[obj_id])
        return
    if s.task_backend == "sync":       # tests: run in the request thread
        _safe_run(kind, obj_id)
        return
    global _pool
    if _pool is None:
        _pool = ThreadPoolExecutor(max_workers=max(1, s.worker_threads), thread_name_prefix="cloudsec-job")
    _pool.submit(_safe_run, kind, obj_id)
