"""Floating SOC AI Assistant chatbot route with live DB telemetry injection."""

from typing import Any

from fastapi import APIRouter, Depends

from backend.classifier_agent import answer_soc_chat
from backend.database import get_db
from backend.dependencies import require_authenticated_user
from backend.schemas import ChatRequest
from backend.services import get_live_soc_context

router = APIRouter(prefix="/api/chat", tags=["SOC Chatbot"])


@router.post("")
def soc_chat(
    payload: ChatRequest,
    current_user: dict[str, Any] = Depends(require_authenticated_user),
) -> dict[str, Any]:
    """Answer SOC analyst/admin questions using live database context (advisory only)."""
    with get_db() as conn:
        live_context = get_live_soc_context(conn)

    history_dicts = [{"role": m.role, "content": m.content} for m in payload.history]
    reply, source = answer_soc_chat(
        user_message=payload.message,
        history=history_dicts,
        live_context=live_context,
    )
    return {
        "reply": reply,
        "ai_source": source,
        "context_timestamp": live_context["generated_at"],
    }
