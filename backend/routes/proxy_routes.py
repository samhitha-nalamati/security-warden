"""In-line proxy ingestion, gateway status, and live agent SSE narration routes."""

import asyncio
import json
import os
from typing import Any

from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import FileResponse, StreamingResponse

from backend.auth import rate_limiter
from backend.database import get_db, get_delivery_dir
from backend.dependencies import require_authenticated_user
from backend.firewall import _safe_join
from backend.services import ingest_and_analyze_file, serialize_case_row
from backend.utils.audit import get_client_ip, utc_now_iso

router = APIRouter(tags=["Proxy & Agent Stream"])

@router.get("/api/proxy/my-ip")
def get_detected_client_ip(request: Request) -> dict[str, str]:
    """Return the caller's actual IP address as seen by the gateway (X-Forwarded-For / socket)."""
    return {"ip": get_client_ip(request)}

@router.post("/api/proxy/ingest")
async def proxy_ingest(
    request: Request,
    file: UploadFile = File(...),
    src_ip: str = Form(...),
    dest_ip: str = Form("10.0.0.50"),
    idempotency_key: str | None = Form(default=None),
    x_idempotency_key: str | None = Header(default=None),
) -> dict[str, Any]:
    """Intercept an incoming file transfer and automatically execute the 5-stage AI pipeline."""
    client_ip = get_client_ip(request)
    try:
        api_limit = max(10, int(os.getenv("RATE_LIMIT_API_PER_MIN", "60")))
    except ValueError:
        api_limit = 60
    if not rate_limiter.check_and_record(f"ingest:{client_ip}", max_requests=api_limit, window_seconds=60):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Proxy ingestion rate limit exceeded. Please wait before sending more transfers.",
        )

    file_bytes = await file.read()
    idem = x_idempotency_key or idempotency_key
    result = ingest_and_analyze_file(
        raw_filename=file.filename,
        content_type=file.content_type,
        file_bytes=file_bytes,
        src_ip=src_ip,
        dest_ip=dest_ip,
        idempotency_key=idem,
    )
    return {"status": "ok", **result}


@router.get("/api/proxy/status")
def get_proxy_status(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Return live gateway & Agentic AI engine status derived from backend health and DB activity."""
    with get_db() as conn:
        pending_count = conn.execute(
            "SELECT COUNT(*) AS c FROM intercepted_files WHERE decision_status = 'PENDING'"
        ).fetchone()["c"]
        total_inspected = conn.execute(
            "SELECT COUNT(*) AS c FROM intercepted_files"
        ).fetchone()["c"]
        last_narration = conn.execute(
            "SELECT timestamp, stage, level FROM agent_narration_logs ORDER BY id DESC LIMIT 1"
        ).fetchone()

    groq_configured = bool(os.getenv("GROQ_API_KEY", "").strip())
    return {
        "gateway_online": True,
        "agent_active": True,
        "ai_mode": "GROQ_LLAMA_3_3_70B" if groq_configured else "DETERMINISTIC_FALLBACK",
        "groq_configured": groq_configured,
        "pending_threats": pending_count,
        "total_inspected": total_inspected,
        "last_agent_activity": dict(last_narration) if last_narration else None,
        "checked_at": utc_now_iso(),
    }


@router.get("/api/proxy/transfers")
def list_recent_transfers(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
    limit: int = 30,
) -> dict[str, Any]:
    """List recent intercepted transfers through the proxy."""
    safe_limit = max(1, min(limit, 100))
    with get_db() as conn:
        rows = conn.execute(
            "SELECT * FROM intercepted_files ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return {"transfers": [serialize_case_row(r) for r in rows]}


@router.get("/api/proxy/inbox")
def get_receiver_inbox(
    dest_ip: str = Query(..., min_length=1, max_length=64),
) -> dict[str, Any]:
    """Unauthenticated DEST inbox returning only safe/approved-safe files delivered to dest_ip."""
    clean_dest = dest_ip.strip()[:64]
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, case_id, filename, file_size, content_type, sha256,
                   src_ip, dest_ip, detection_trigger, detection_status,
                   file_state, decision_status, created_at, updated_at
            FROM intercepted_files
            WHERE dest_ip = ?
              AND file_state = 'DELIVERED'
              AND decision_status IN ('AUTO_DELIVERED', 'REJECTED_ALLOWED')
            ORDER BY id DESC
            LIMIT 20
            """,
            (clean_dest,),
        ).fetchall()
    return {
        "dest_ip": clean_dest,
        "files": [dict(r) for r in rows],
    }


@router.get("/api/proxy/inbox/{file_id}/download")
def download_inbox_file(file_id: str) -> FileResponse:
    """Serve a delivered file from get_delivery_dir() if cleared; return 403 if quarantined or blocked."""
    clean_id = file_id.strip()
    with get_db() as conn:
        if clean_id.isdigit():
            row = conn.execute(
                "SELECT * FROM intercepted_files WHERE id = ?",
                (int(clean_id),),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM intercepted_files WHERE case_id = ?",
                (clean_id,),
            ).fetchone()

    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Requested file record was not found.",
        )

    if row["file_state"] != "DELIVERED" or row["decision_status"] not in (
        "AUTO_DELIVERED",
        "REJECTED_ALLOWED",
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: file is quarantined or blocked by Security Warden policy.",
        )

    safe_dest_name = f"{row['case_id']}_{os.path.basename(row['filename'])}"
    delivery_path = _safe_join(get_delivery_dir(), safe_dest_name)
    if not os.path.isfile(delivery_path):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Delivered file payload is no longer present in delivery storage.",
        )

    return FileResponse(
        path=delivery_path,
        filename=row["filename"],
        media_type=row["content_type"] or "application/octet-stream",
    )


@router.get("/api/agent/logs")
def get_agent_logs(
    current_user: dict[str, Any] = Depends(require_authenticated_user),
    after_id: int = 0,
    limit: int = 40,
) -> dict[str, Any]:
    """Polling fallback endpoint returning recent Agentic AI narration logs."""
    safe_limit = max(1, min(limit, 100))
    with get_db() as conn:
        rows = conn.execute(
            """
            SELECT id, case_id, stage, message, level, metadata_json, timestamp
            FROM agent_narration_logs
            WHERE id > ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (after_id, safe_limit),
        ).fetchall()
    items = [dict(r) for r in reversed(rows)]
    return {"logs": items}


@router.get("/api/agent/stream")
async def stream_agent_logs(
    request: Request,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> StreamingResponse:
    """Server-Sent Events (SSE) stream for live Agentic AI pipeline narration."""

    async def event_generator():
        with get_db() as conn:
            latest_row = conn.execute(
                "SELECT COALESCE(MAX(id), 0) AS max_id FROM agent_narration_logs"
            ).fetchone()
            latest = int(latest_row["max_id"] or 0) if latest_row else 0
        last_id = max(0, latest - 10)

        # Send up to 8 heartbeats/polls then let EventSource reconnect cleanly (serverless-friendly)
        for _ in range(30):
            if await request.is_disconnected():
                break
            with get_db() as conn:
                rows = conn.execute(
                    """
                    SELECT id, case_id, stage, message, level, timestamp
                    FROM agent_narration_logs
                    WHERE id > ?
                    ORDER BY id ASC
                    LIMIT 25
                    """,
                    (last_id,),
                ).fetchall()
            if rows:
                for row in rows:
                    last_id = row["id"]
                    payload = json.dumps(dict(row))
                    yield f"event: narration\ndata: {payload}\n\n"
            else:
                yield f"event: heartbeat\ndata: {json.dumps({'ts': utc_now_iso(), 'online': True})}\n\n"
            await asyncio.sleep(2.0)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
