"""Threat Command Center & Shared File Explorer routes."""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from backend.database import get_db
from backend.dependencies import require_analyst, require_authenticated_user
from backend.schemas import ThreatDecisionRequest
from backend.services import execute_threat_decision, serialize_case_row
from backend.utils.audit import get_client_ip

router = APIRouter(tags=["Threats & Files"])


@router.get("/api/threats")
def list_threats(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
    decision_status: str = Query(default="ALL", max_length=32),
    severity: str = Query(default="ALL", max_length=16),
    search: str = Query(default="", max_length=120),
) -> dict[str, Any]:
    """List suspicious and malicious cases for the Analyst Threat Command Center."""
    clauses = ["detection_status IN ('SUSPICIOUS', 'MALICIOUS') OR decision_status = 'REJECTED_ALLOWED'"]
    params: list[Any] = []

    if decision_status and decision_status != "ALL":
        clauses = ["decision_status = ?"]
        params.append(decision_status)
    if severity and severity != "ALL":
        clauses.append("severity = ?")
        params.append(severity)
    if search.strip():
        q = f"%{search.strip().lower()}%"
        clauses.append(
            "(LOWER(filename) LIKE ? OR LOWER(src_ip) LIKE ? OR LOWER(dest_ip) LIKE ? OR LOWER(sha256) LIKE ? OR LOWER(case_id) LIKE ?)"
        )
        params.extend([q, q, q, q, q])

    where_sql = " AND ".join(f"({c})" for c in clauses)
    with get_db() as conn:
        rows = conn.execute(
            f"SELECT * FROM intercepted_files WHERE {where_sql} ORDER BY id DESC",
            params,
        ).fetchall()
    return {"threats": [serialize_case_row(r) for r in rows]}


@router.get("/api/threats/{case_id}")
def get_threat_detail(
    case_id: str,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Get full case telemetry and agent narration logs for a single case."""
    with get_db() as conn:
        row = conn.execute(
            "SELECT * FROM intercepted_files WHERE case_id = ?", (case_id,)
        ).fetchone()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Case '{case_id}' not found.",
            )
        narrations = conn.execute(
            "SELECT id, stage, message, level, timestamp FROM agent_narration_logs WHERE case_id = ? ORDER BY id ASC",
            (case_id,),
        ).fetchall()
    return {
        "case": serialize_case_row(row),
        "narration_logs": [dict(n) for n in narrations],
    }


@router.post("/api/threats/{case_id}/decide")
def decide_threat(
    case_id: str,
    payload: ThreatDecisionRequest,
    request: Request,
    analyst_user: dict[str, Any] = Depends(require_analyst),
) -> dict[str, Any]:
    """Execute APPROVE, REJECT, or POSTPONE with mandatory analyst password verification."""
    client_ip = get_client_ip(request)
    updated_case = execute_threat_decision(
        case_id=case_id,
        decision=payload.decision,
        analyst_password=payload.password,
        analyst_user=analyst_user,
        client_ip=client_ip,
    )
    return {
        "status": "ok",
        "message": f"Decision {payload.decision} executed for case {case_id}.",
        "case": updated_case,
    }


@router.get("/api/files/stats")
def get_file_explorer_stats(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, int]:
    """Live database counts for the Shared File Explorer filter pills."""
    with get_db() as conn:
        all_count = conn.execute("SELECT COUNT(*) AS c FROM intercepted_files").fetchone()["c"]
        suspicious_count = conn.execute(
            "SELECT COUNT(*) AS c FROM intercepted_files WHERE detection_status IN ('SUSPICIOUS', 'MALICIOUS')"
        ).fetchone()["c"]
        safe_count = conn.execute(
            "SELECT COUNT(*) AS c FROM intercepted_files WHERE file_state = 'DELIVERED' OR detection_status = 'SAFE'"
        ).fetchone()["c"]
        blocked_quarantined = conn.execute(
            "SELECT COUNT(*) AS c FROM intercepted_files WHERE file_state IN ('QUARANTINED', 'PURGED', 'BLOCKED')"
        ).fetchone()["c"]
    return {
        "all": all_count,
        "suspicious": suspicious_count,
        "safe": safe_count,
        "blocked_quarantined": blocked_quarantined,
    }


@router.get("/api/files")
def list_files(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
    filter_type: str = Query(default="ALL", max_length=32),
    search: str = Query(default="", max_length=120),
) -> dict[str, Any]:
    """List intercepted files with filter pill and search support."""
    clauses = ["1=1"]
    params: list[Any] = []

    if filter_type == "SUSPICIOUS":
        clauses.append("detection_status IN ('SUSPICIOUS', 'MALICIOUS')")
    elif filter_type == "SAFE":
        clauses.append("(file_state = 'DELIVERED' OR detection_status = 'SAFE')")
    elif filter_type == "BLOCKED_QUARANTINED":
        clauses.append("file_state IN ('QUARANTINED', 'PURGED', 'BLOCKED')")

    if search.strip():
        q = f"%{search.strip().lower()}%"
        clauses.append(
            "(LOWER(filename) LIKE ? OR LOWER(src_ip) LIKE ? OR LOWER(dest_ip) LIKE ? OR LOWER(sha256) LIKE ? OR LOWER(case_id) LIKE ?)"
        )
        params.extend([q, q, q, q, q])

    where_sql = " AND ".join(clauses)
    with get_db() as conn:
        rows = conn.execute(
            f"SELECT * FROM intercepted_files WHERE {where_sql} ORDER BY id DESC",
            params,
        ).fetchall()
    return {"files": [serialize_case_row(r) for r in rows]}


@router.get("/api/files/{case_id}")
def get_file_detail(
    case_id: str,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Return detailed investigation data for a specific file transfer."""
    return get_threat_detail(case_id, current_user)
