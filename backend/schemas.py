"""Pydantic request and response schemas for Security Warden."""

from typing import Any, Literal
from pydantic import BaseModel, EmailStr, Field, field_validator


class RegisterRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    confirm_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("full_name")
    @classmethod
    def strip_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        return cleaned


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)


class UserPublic(BaseModel):
    id: int
    name: str
    email: str
    role: Literal["ADMIN", "SECURITY_ANALYST"]
    is_seeded_admin: bool = False
    created_at: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in_minutes: int
    user: UserPublic


class AdminCreateAnalystRequest(BaseModel):
    name: str | None = Field(default=None, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    admin_password: str = Field(..., min_length=1, max_length=128)


class AdminDeleteAnalystRequest(BaseModel):
    admin_password: str = Field(..., min_length=1, max_length=128)


class AdminUnblockIPRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)
    admin_password: str = Field(..., min_length=1, max_length=128)


class FirewallBlockRequest(BaseModel):
    ip_address: str = Field(..., min_length=3, max_length=64)
    case_id: str | None = None
    threat_reason: str = Field(..., min_length=3, max_length=500)


class ThreatDecisionRequest(BaseModel):
    decision: Literal["APPROVE", "REJECT", "POSTPONE"]
    password: str = Field(..., min_length=1, max_length=128)
    notes: str | None = Field(default=None, max_length=500)


class ContactRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    subject: str = Field(..., min_length=3, max_length=150)
    message: str = Field(..., min_length=10, max_length=4000)


class ChatMessageItem(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(..., min_length=1, max_length=2000)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=2000)
    history: list[ChatMessageItem] = Field(default_factory=list)


class AIClassificationResult(BaseModel):
    threat_type: Literal[
        "Ransomware",
        "Trojan / Dropper",
        "Malicious Script / Remote Shell",
        "InfoStealer / Credential Harvester",
        "Data Exfiltration Anomaly",
        "Disguised Executable",
        "Benign",
    ]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence_score: int = Field(..., ge=0, le=100)
    mitre_attack_id: str
    mitre_attack_name: str
    threat_description: str
    reasoning_summary: str
    mitigation_measures: list[str]
    detection_indicators: list[str]
    ai_source: Literal["GROQ_LLAMA_3_3_70B", "DETERMINISTIC_FALLBACK"] = "DETERMINISTIC_FALLBACK"


class StandardMessageResponse(BaseModel):
    status: str
    message: str
    data: dict[str, Any] | None = None
