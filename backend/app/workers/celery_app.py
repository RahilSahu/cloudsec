"""Celery worker entry point: ``celery -A app.workers.celery_app worker``.

Workers run with acks_late and prefetch 1 so a crashed worker does not lose a
job, and each task re-reads its row: a cancelled or already-finished job is a
no-op.
"""
from __future__ import annotations

from celery import Celery

from ..config import get_settings
from ..security.redact import install_log_redaction

_s = get_settings()
app = Celery("cloudsec", broker=_s.broker_url)
app.conf.update(task_acks_late=True, worker_prefetch_multiplier=1, task_serializer="json",
                accept_content=["json"], result_backend=None, task_ignore_result=True,
                worker_hijack_root_logger=False, task_time_limit=6 * 3600)
install_log_redaction()


@app.task(name="cloudsec.run_assessment")
def run_assessment_task(assessment_id: str) -> None:
    from ..core.engine import run_assessment
    run_assessment(assessment_id)


@app.task(name="cloudsec.run_discovery")
def run_discovery_task(discovery_id: str) -> None:
    from ..discovery.engine import run_discovery
    run_discovery(discovery_id)


@app.task(name="cloudsec.run_external")
def run_external_task(assessment_id: str) -> None:
    from ..discovery.external import run_external_assessment
    run_external_assessment(assessment_id)
