from __future__ import annotations

import json

from sqlalchemy.orm import Session

from app.models import Project
from app.services.exporters.context import (  # noqa: F401
    CONTROL_LABELS,
    DOMAIN_LABELS,
    EXPOSURE_LABELS,
    SEVERITY_LABELS,
    STATUS_LABELS,
    TCVN_MAP,
    _finding_row,
    build_export_context,
    vn_time,
)
from app.services.exporters.drawio_exporter import build_drawio_xml
from app.services.exporters.excel_exporter import build_findings_xlsx
from app.services.exporters.json_exporter import build_json_document, dumps_json
from app.services.exporters.retest_excel_exporter import build_retest_diff_xlsx


def build_findings_json(session: Session, project: Project) -> dict:
    return build_export_context(session, project)


__all__ = [
    "CONTROL_LABELS",
    "DOMAIN_LABELS",
    "EXPOSURE_LABELS",
    "SEVERITY_LABELS",
    "STATUS_LABELS",
    "TCVN_MAP",
    "build_drawio_xml",
    "build_export_context",
    "build_findings_json",
    "build_findings_xlsx",
    "build_json_document",
    "build_retest_diff_xlsx",
    "dumps_json",
    "vn_time",
]
