"""Core orchestration services for ingestion, threat decisions, and SOC analytics."""

import json
import sqlite3
from typing import Any
import uuid

from fastapi import HTTPException, status

from backend.auth import verify_password
from backend.classifier_agent import classify_threat_with_agent, deterministic_classify
from backend.database import get_db
from backend.detection_engine import (
    run_behavioral_heuristics,
    run_static_heuristics,
    validate_file_upload,
)
from backend.firewall import (
    block_source_ip,
    is_ip_blocked,
    purge_quarantined_file,
    release_quarantined_to_delivery,
    write_delivery_file,
    write_quarantine_file,
)
from backend.models import ELIGIBLE_DECISION_STATES
from backend.utils.audit import record_audit_event, record_narration, utc_now_iso
from backend.utils.entropy import calculate_shannon_entropy
from backend.utils.hashing import compute_sha256, generate_storage_name, sanitize_filename


def serialize_case_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    """Convert an intercepted_files DB row into a clean JSON-serializable dict."""
    r = dict(row)
    return {
        "id": r["id"],
        "case_id": r["case_id"],
        "idempotency_key": r["idempotency_key"],
        "filename": r["filename"],
        "file_size": r["file_size"],
        "content_type": r["content_type"],
        "sha256": r["sha256"],
        "src_ip": r["src_ip"],
        "dest_ip": r["dest_ip"],
        "detection_trigger": r["detection_trigger"],
        "detection_status": r["detection_status"],
        "file_state": r["file_state"],
        "decision_status": r["decision_status"],
        "static_score": r["static_score"],
        "dynamic_score": r["dynamic_score"],
        "shannon_entropy": r["shannon_entropy"],
        "flagged_indicators": json.loads(r.get("flagged_indicators_json") or "[]"),
        "static_breakdown": json.loads(r.get("static_breakdown_json") or "{}"),
        "dynamic_breakdown": json.loads(r.get("dynamic_breakdown_json") or "{}"),
        "threat_type": r["threat_type"],
        "severity": r["severity"],
        "confidence_score": r["confidence_score"],
        "mitre_attack_id": r["mitre_attack_id"],
        "mitre_attack_name": r["mitre_attack_name"],
        "threat_description": r["threat_description"],
        "reasoning_summary": r["reasoning_summary"],
        "mitigation_measures": json.loads(r.get("mitigation_measures_json") or "[]"),
        "ai_source": r["ai_source"],
        "verified_by_user_id": r["verified_by_user_id"],
        "verified_by_email": r["verified_by_email"],
        "verified_at": r["verified_at"],
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
    }


def ingest_and_analyze_file(
    *,
    raw_filename: str | None,
    content_type: str | None,
    file_bytes: bytes,
    src_ip: str,
    dest_ip: str,
    idempotency_key: str | None = None,
) -> dict[str, Any]:
    """Execute the full event-driven 5-stage Security Warden interception pipeline."""
    clean_src_ip = (src_ip or "127.0.0.1").strip()[:64]
    clean_dest_ip = (dest_ip or "10.0.0.50").strip()[:64]
    sanitized_name = sanitize_filename(raw_filename)

    valid, validation_error = validate_file_upload(sanitized_name, file_bytes)
    if not valid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=validation_error)

    with get_db() as conn:
        # 1. Firewall check before processing payload
        active_block = is_ip_blocked(conn, clean_src_ip)
        if active_block:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Transfer rejected by gateway firewall: source IP {clean_src_ip} is blocked "
                    f"(Case {active_block.get('case_id') or 'N/A'})."
                ),
            )

        # 2. Idempotency check
        if idempotency_key:
            existing = conn.execute(
                "SELECT * FROM intercepted_files WHERE idempotency_key = ?",
                (idempotency_key.strip()[:128],),
            ).fetchone()
            if existing:
                return {"case": serialize_case_row(existing), "idempotent_replay": True}

        case_id = f"CASE-{uuid.uuid4().hex[:10].upper()}"
        sha256 = compute_sha256(file_bytes)
        now = utc_now_iso()
        storage_name = generate_storage_name(sanitized_name)

        # Stage 2: Tiered Threat Intelligence Lookup
        known_good = conn.execute(
            "SELECT * FROM known_good_hashes WHERE sha256 = ?",
            (sha256,),
        ).fetchone()
        known_bad = conn.execute(
            "SELECT * FROM known_bad_hashes WHERE sha256 = ?",
            (sha256,),
        ).fetchone()

        if known_good:
            entropy = calculate_shannon_entropy(file_bytes)
            write_delivery_file(case_id, sanitized_name, file_bytes)
            static_info = {
                "static_score": 0,
                "shannon_entropy": entropy,
                "high_entropy_flag": entropy > 7.2,
                "entropy_note": "Known-good SHA-256 bypasses heuristic quarantine.",
                "detected_magic": "KNOWN_GOOD",
                "claimed_extension": sanitized_name.rsplit(".", 1)[-1] if "." in sanitized_name else "",
                "magic_mismatch": False,
                "code_indicators": [],
                "indicators": ["known_good_sha256_match"],
            }
            dynamic_info = {
                "dynamic_score": 0,
                "inferred_static_behaviors": {"score": 0, "behaviors": [], "categories": []},
                "observed_transfer_metadata": {"score": 0, "src_ip": clean_src_ip, "anomalies": []},
                "indicators": [],
            }
            ai_result = deterministic_classify(
                filename=sanitized_name,
                sha256=sha256,
                detection_trigger="Known-Good SHA",
                static_info=static_info,
                dynamic_info=dynamic_info,
                is_suspicious_verdict=False,
            )
            conn.execute(
                """
                INSERT INTO intercepted_files (
                    case_id, idempotency_key, filename, storage_name, file_size, content_type,
                    sha256, src_ip, dest_ip, detection_trigger, detection_status, file_state,
                    decision_status, static_score, dynamic_score, shannon_entropy,
                    flagged_indicators_json, static_breakdown_json, dynamic_breakdown_json,
                    threat_type, severity, confidence_score, mitre_attack_id, mitre_attack_name,
                    threat_description, reasoning_summary, mitigation_measures_json, ai_source,
                    created_at, updated_at
                ) VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, 'Known-Good SHA', 'SAFE', 'DELIVERED',
                          'AUTO_DELIVERED', 0, 0, ?, ?, ?, ?, ?, 'LOW', 100, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    idempotency_key.strip()[:128] if idempotency_key else None,
                    sanitized_name,
                    len(file_bytes),
                    content_type or "application/octet-stream",
                    sha256,
                    clean_src_ip,
                    clean_dest_ip,
                    entropy,
                    json.dumps(["known_good_sha256_match"]),
                    json.dumps(static_info),
                    json.dumps(dynamic_info),
                    ai_result.threat_type,
                    ai_result.mitre_attack_id,
                    ai_result.mitre_attack_name,
                    f"Verified known-good hash ({known_good['description'] or 'Allowlisted'}). Delivered to {clean_dest_ip}.",
                    ai_result.reasoning_summary,
                    json.dumps(ai_result.mitigation_measures),
                    ai_result.ai_source,
                    now,
                    now,
                ),
            )
            record_narration(
                conn,
                case_id=case_id,
                stage="INGESTION",
                message=f"Intercepted '{sanitized_name}' ({len(file_bytes)} B) from {clean_src_ip} -> {clean_dest_ip}. SHA-256: {sha256[:16]}...",
            )
            record_narration(
                conn,
                case_id=case_id,
                stage="THREAT_INTEL",
                message=f"Matched known-good intelligence. Delivered cleanly to {clean_dest_ip}.",
                level="SUCCESS",
            )
            row = conn.execute(
                "SELECT * FROM intercepted_files WHERE case_id = ?", (case_id,)
            ).fetchone()
            return {"case": serialize_case_row(row), "idempotent_replay": False}

        # Run Stage 3 (Static) and Stage 4 (Behavioral) safely without executing payload
        static_info = run_static_heuristics(sanitized_name, file_bytes)
        dynamic_info = run_behavioral_heuristics(conn, src_ip=clean_src_ip, data=file_bytes)
        static_score = int(static_info["static_score"])
        dynamic_score = int(dynamic_info["dynamic_score"])
        combined_score = min(100, int(round(static_score * 0.55 + dynamic_score * 0.45)))

        is_known_bad = known_bad is not None
        is_heuristic_flagged = static_score >= 35 or dynamic_score >= 35 or combined_score >= 35
        is_suspicious = is_known_bad or is_heuristic_flagged

        if is_known_bad:
            detection_trigger = "Known-Bad SHA"
            detection_status = "MALICIOUS"
        elif is_heuristic_flagged:
            detection_trigger = "Heuristic Anomaly"
            detection_status = "MALICIOUS" if max(static_score, dynamic_score) >= 70 else "SUSPICIOUS"
        else:
            detection_trigger = "Clean / Benign"
            detection_status = "SAFE"

        all_indicators = list(
            dict.fromkeys(static_info["indicators"] + dynamic_info["indicators"])
        )
        if is_known_bad:
            all_indicators.insert(0, f"known_bad_sha256:{known_bad['threat_name']}")

        # Stage 5: AI Threat Classification (Groq or deterministic fallback)
        ai_result = classify_threat_with_agent(
            filename=sanitized_name,
            file_size=len(file_bytes),
            sha256=sha256,
            src_ip=clean_src_ip,
            dest_ip=clean_dest_ip,
            detection_trigger=detection_trigger,
            static_info=static_info,
            dynamic_info=dynamic_info,
            known_bad_row=dict(known_bad) if known_bad else None,
            is_suspicious_verdict=is_suspicious,
        )

        if is_suspicious:
            write_quarantine_file(storage_name, file_bytes)
            file_state = "QUARANTINED"
            decision_status = "PENDING"
            stored_ref = storage_name
        else:
            write_delivery_file(case_id, sanitized_name, file_bytes)
            file_state = "DELIVERED"
            decision_status = "AUTO_DELIVERED"
            stored_ref = None

        conn.execute(
            """
            INSERT INTO intercepted_files (
                case_id, idempotency_key, filename, storage_name, file_size, content_type,
                sha256, src_ip, dest_ip, detection_trigger, detection_status, file_state,
                decision_status, static_score, dynamic_score, shannon_entropy,
                flagged_indicators_json, static_breakdown_json, dynamic_breakdown_json,
                threat_type, severity, confidence_score, mitre_attack_id, mitre_attack_name,
                threat_description, reasoning_summary, mitigation_measures_json, ai_source,
                created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                idempotency_key.strip()[:128] if idempotency_key else None,
                sanitized_name,
                stored_ref,
                len(file_bytes),
                content_type or "application/octet-stream",
                sha256,
                clean_src_ip,
                clean_dest_ip,
                detection_trigger,
                detection_status,
                file_state,
                decision_status,
                static_score,
                dynamic_score,
                static_info["shannon_entropy"],
                json.dumps(ai_result.detection_indicators or all_indicators),
                json.dumps(static_info),
                json.dumps(dynamic_info),
                ai_result.threat_type,
                ai_result.severity,
                ai_result.confidence_score,
                ai_result.mitre_attack_id,
                ai_result.mitre_attack_name,
                ai_result.threat_description,
                ai_result.reasoning_summary,
                json.dumps(ai_result.mitigation_measures),
                ai_result.ai_source,
                now,
                now,
            ),
        )

        # Record pipeline narration trail
        record_narration(
            conn,
            case_id=case_id,
            stage="INGESTION",
            message=f"Intercepted '{sanitized_name}' ({len(file_bytes)} B) from {clean_src_ip} -> {clean_dest_ip}. SHA-256: {sha256[:16]}...",
        )
        record_narration(
            conn,
            case_id=case_id,
            stage="THREAT_INTEL",
            message=(
                f"CRITICAL HIT in known_bad_hashes: {known_bad['threat_name']}."
                if is_known_bad
                else "No hash match in known-good or known-bad intelligence; advancing to heuristics."
            ),
            level="CRITICAL" if is_known_bad else "INFO",
        )
        record_narration(
            conn,
            case_id=case_id,
            stage="STATIC_HEURISTICS",
            message=f"Static score {static_score}/100, entropy {static_info['shannon_entropy']:.2f}, magic={static_info['detected_magic']}.",
            level="WARNING" if static_score >= 35 else "INFO",
        )
        record_narration(
            conn,
            case_id=case_id,
            stage="BEHAVIORAL_HEURISTICS",
            message=f"Behavioral score {dynamic_score}/100 (inferred={dynamic_info['inferred_static_behaviors']['score']}, metadata={dynamic_info['observed_transfer_metadata']['score']}).",
            level="WARNING" if dynamic_score >= 35 else "INFO",
        )
        record_narration(
            conn,
            case_id=case_id,
            stage="AI_CLASSIFICATION",
            message=(
                f"Classified as {ai_result.threat_type} [{ai_result.severity}, {ai_result.confidence_score}%] "
                f"MITRE {ai_result.mitre_attack_id} via {ai_result.ai_source}."
            ),
            level="CRITICAL" if ai_result.severity == "CRITICAL" else ("WARNING" if is_suspicious else "SUCCESS"),
        )
        record_narration(
            conn,
            case_id=case_id,
            stage="GOVERNANCE",
            message=(
                "File isolated in QUARANTINE. Awaiting human Security Analyst password-verified mitigation decision."
                if is_suspicious
                else f"File verified benign and delivered to {clean_dest_ip}."
            ),
            level="WARNING" if is_suspicious else "SUCCESS",
        )

        row = conn.execute(
            "SELECT * FROM intercepted_files WHERE case_id = ?", (case_id,)
        ).fetchone()
        return {"case": serialize_case_row(row), "idempotent_replay": False}


def execute_threat_decision(
    *,
    case_id: str,
    decision: str,
    analyst_password: str,
    analyst_user: dict[str, Any],
    client_ip: str | None = None,
) -> dict[str, Any]:
    """Atomically verify analyst password and apply APPROVE, REJECT, or POSTPONE."""
    with get_db() as conn:
        user_row = conn.execute(
            "SELECT id, email, role, password_hash FROM users WHERE id = ?",
            (analyst_user["id"],),
        ).fetchone()
        if not user_row or not verify_password(analyst_password, user_row["password_hash"]):
            record_audit_event(
                conn,
                event_type="THREAT_DECISION_AUTH_FAILED",
                actor_user_id=analyst_user["id"],
                actor_email=analyst_user["email"],
                actor_role=analyst_user["role"],
                target_type="CASE",
                target_id=case_id,
                summary=f"Failed analyst password verification for {decision} on {case_id}",
                ip_address=client_ip,
            )
            conn.commit()
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Password verification failed. Action aborted.",
            )

        # Fetch case and verify eligibility atomically
        case_row = conn.execute(
            "SELECT * FROM intercepted_files WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        if not case_row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Case '{case_id}' was not found.",
            )

        if case_row["decision_status"] not in ELIGIBLE_DECISION_STATES:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Case '{case_id}' is already finalized with status '{case_row['decision_status']}' "
                    "and cannot undergo conflicting transitions."
                ),
            )

        now = utc_now_iso()
        if decision == "APPROVE":
            new_decision = "APPROVED"
            new_file_state = "PURGED"
            new_detection_status = case_row["detection_status"]
        elif decision == "REJECT":
            new_decision = "REJECTED_ALLOWED"
            new_file_state = "DELIVERED"
            new_detection_status = "SAFE"
        elif decision == "POSTPONE":
            if case_row["decision_status"] == "POSTPONED":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Case '{case_id}' is already in POSTPONED state.",
                )
            new_decision = "POSTPONED"
            new_file_state = "QUARANTINED"
            new_detection_status = case_row["detection_status"]
        else:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid decision.")

        # Row-level status precondition prevents concurrent duplicate/conflicting updates
        cursor = conn.execute(
            """
            UPDATE intercepted_files
            SET decision_status = ?,
                file_state = ?,
                detection_status = ?,
                verified_by_user_id = ?,
                verified_by_email = ?,
                verified_at = ?,
                updated_at = ?
            WHERE case_id = ? AND decision_status IN ('PENDING', 'POSTPONED')
            """,
            (
                new_decision,
                new_file_state,
                new_detection_status,
                user_row["id"],
                user_row["email"],
                now,
                now,
                case_id,
            ),
        )
        if cursor.rowcount == 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Case state changed concurrently; decision rejected to preserve integrity.",
            )

        if decision == "APPROVE":
            reason = f"{case_row['threat_type'] or 'Threat'} ({case_row['mitre_attack_id'] or 'N/A'}) — {case_row['filename']}"
            block_source_ip(
                conn,
                ip_address=case_row["src_ip"],
                case_id=case_id,
                threat_reason=reason,
                approved_by_user_id=user_row["id"],
                approved_by_email=user_row["email"],
                actor_role=user_row["role"],
                client_ip=client_ip,
            )
            purge_quarantined_file(case_row["storage_name"])
            record_narration(
                conn,
                case_id=case_id,
                stage="MITIGATION_APPROVED",
                message=f"Analyst {user_row['email']} APPROVED block on {case_row['src_ip']} and purged quarantined file.",
                level="CRITICAL",
            )
        elif decision == "REJECT":
            conn.execute(
                """
                INSERT OR IGNORE INTO known_good_hashes (
                    sha256, description, added_by_user_id, added_by_email, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    case_row["sha256"],
                    f"Released as safe from {case_id} ({case_row['filename']})",
                    user_row["id"],
                    user_row["email"],
                    now,
                ),
            )
            release_quarantined_to_delivery(
                case_row["storage_name"], case_id, case_row["filename"]
            )
            record_narration(
                conn,
                case_id=case_id,
                stage="MITIGATION_REJECTED",
                message=f"Analyst {user_row['email']} REJECTED alert; SHA-256 added to known-good and file delivered to {case_row['dest_ip']}.",
                level="SUCCESS",
            )
        elif decision == "POSTPONE":
            record_narration(
                conn,
                case_id=case_id,
                stage="MITIGATION_POSTPONED",
                message=f"Analyst {user_row['email']} POSTPONED decision; file remains isolated in quarantine.",
                level="WARNING",
            )

        record_audit_event(
            conn,
            event_type=f"THREAT_DECISION_{decision}",
            actor_user_id=user_row["id"],
            actor_email=user_row["email"],
            actor_role=user_row["role"],
            target_type="CASE",
            target_id=case_id,
            summary=f"Analyst {user_row['email']} executed {decision} on {case_id}",
            details={
                "src_ip": case_row["src_ip"],
                "sha256": case_row["sha256"],
                "new_decision_status": new_decision,
                "new_file_state": new_file_state,
            },
            ip_address=client_ip,
        )

        updated = conn.execute(
            "SELECT * FROM intercepted_files WHERE case_id = ?", (case_id,)
        ).fetchone()
        return serialize_case_row(updated)


def get_live_soc_context(conn: sqlite3.Connection) -> dict[str, Any]:
    """Build real-time DB telemetry context for chatbot, admin overview, and reports."""
    today_prefix = utc_now_iso()[:10]

    total_files = conn.execute("SELECT COUNT(*) AS c FROM intercepted_files").fetchone()["c"]
    total_threats = conn.execute(
        "SELECT COUNT(*) AS c FROM intercepted_files WHERE detection_status IN ('SUSPICIOUS', 'MALICIOUS')"
    ).fetchone()["c"]
    blocked_today = conn.execute(
        "SELECT COUNT(*) AS c FROM blocked_ips WHERE blocked_at LIKE ?",
        (f"{today_prefix}%",),
    ).fetchone()["c"]
    active_blocked_count = conn.execute(
        "SELECT COUNT(*) AS c FROM blocked_ips WHERE is_active = 1"
    ).fetchone()["c"]
    active_analysts = conn.execute(
        "SELECT COUNT(*) AS c FROM users WHERE role = 'SECURITY_ANALYST'"
    ).fetchone()["c"]

    decision_rows = conn.execute(
        "SELECT decision_status, COUNT(*) AS c FROM intercepted_files GROUP BY decision_status"
    ).fetchall()
    decisions = {
        "AUTO_DELIVERED": 0,
        "PENDING": 0,
        "APPROVED": 0,
        "REJECTED_ALLOWED": 0,
        "POSTPONED": 0,
    }
    for r in decision_rows:
        decisions[r["decision_status"]] = r["c"]

    severity_rows = conn.execute(
        """
        SELECT severity, COUNT(*) AS c
        FROM intercepted_files
        WHERE detection_status IN ('SUSPICIOUS', 'MALICIOUS')
        GROUP BY severity
        """
    ).fetchall()
    severities = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for r in severity_rows:
        if r["severity"] in severities:
            severities[r["severity"]] = r["c"]

    blocked_rows = conn.execute(
        """
        SELECT ip_address, case_id, threat_reason, approved_by_email, blocked_at
        FROM blocked_ips
        WHERE is_active = 1
        ORDER BY id DESC
        LIMIT 25
        """
    ).fetchall()

    recent_rows = conn.execute(
        """
        SELECT case_id, filename, src_ip, dest_ip, detection_status, file_state,
               decision_status, threat_type, severity, confidence_score,
               mitre_attack_id, mitre_attack_name, created_at
        FROM intercepted_files
        WHERE detection_status IN ('SUSPICIOUS', 'MALICIOUS')
        ORDER BY id DESC
        LIMIT 10
        """
    ).fetchall()

    return {
        "generated_at": utc_now_iso(),
        "summary": {
            "total_files_inspected": total_files,
            "total_threats_detected": total_threats,
            "blocked_today": blocked_today,
            "active_blocked_ips": active_blocked_count,
            "active_security_analysts": active_analysts,
        },
        "decision_counts": decisions,
        "severity_distribution": severities,
        "active_blocked_ips": [dict(r) for r in blocked_rows],
        "recent_detections": [dict(r) for r in recent_rows],
    }
