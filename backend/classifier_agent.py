"""Agentic AI Threat Classifier & SOC Assistant with Groq + Deterministic Fallback."""

import json
import os
from typing import Any

from groq import Groq

from backend.models import (
    ALLOWED_MITIGATION_CODES,
    ALLOWED_SEVERITIES,
    ALLOWED_THREAT_TYPES,
    DEFAULT_MITRE_BY_THREAT_TYPE,
    MITRE_ATTACK_CATALOG,
)
from backend.schemas import AIClassificationResult

GROQ_MODEL = "llama-3.3-70b-versatile"


def _validate_mitre(threat_type: str, mitre_id: str | None) -> tuple[str, str]:
    """Ensure MITRE ATT&CK technique IDs come strictly from our maintained catalog."""
    if mitre_id and mitre_id.strip().upper() in MITRE_ATTACK_CATALOG:
        clean_id = mitre_id.strip().upper()
        return clean_id, MITRE_ATTACK_CATALOG[clean_id]
    return DEFAULT_MITRE_BY_THREAT_TYPE.get(
        threat_type, ("T1204.002", MITRE_ATTACK_CATALOG["T1204.002"])
    )


def deterministic_classify(
    *,
    filename: str,
    sha256: str,
    detection_trigger: str,
    static_info: dict[str, Any],
    dynamic_info: dict[str, Any],
    known_bad_row: dict[str, Any] | None = None,
    is_suspicious_verdict: bool = True,
) -> AIClassificationResult:
    """Rule-based, reproducible fallback classification matching the exact AI schema."""
    static_score = int(static_info.get("static_score", 0))
    dynamic_score = int(dynamic_info.get("dynamic_score", 0))
    entropy = float(static_info.get("shannon_entropy", 0.0))
    all_indicators = list(
        dict.fromkeys(static_info.get("indicators", []) + dynamic_info.get("indicators", []))
    )

    if known_bad_row:
        threat_type = (
            known_bad_row["threat_type"]
            if known_bad_row["threat_type"] in ALLOWED_THREAT_TYPES
            else "Trojan / Dropper"
        )
        mitre_id, mitre_name = _validate_mitre(threat_type, known_bad_row.get("mitre_attack_id"))
        return AIClassificationResult(
            threat_type=threat_type,
            severity="CRITICAL",
            confidence_score=100,
            mitre_attack_id=mitre_id,
            mitre_attack_name=mitre_name,
            threat_description=(
                f"File '{filename}' matches known-bad threat intelligence "
                f"({known_bad_row['threat_name']}, SHA-256: {sha256[:16]}...)."
            ),
            reasoning_summary=(
                "Deterministic hash lookup matched a verified malicious signature in known_bad_hashes. "
                "File was quarantined automatically without execution; human analyst verification is "
                "required before blocking the source IP or purging the payload."
            ),
            mitigation_measures=["BLOCK_SRC_IP", "PURGE_STAGED_FILE", "ISOLATE_ENDPOINT"],
            detection_indicators=all_indicators or [f"known_bad_sha256:{known_bad_row['threat_name']}"],
            ai_source="DETERMINISTIC_FALLBACK",
        )

    if not is_suspicious_verdict:
        mitre_id, mitre_name = _validate_mitre("Benign", "NONE")
        entropy_clause = (
            f" Elevated Shannon entropy ({entropy:.2f}) was observed, which alone does not establish maliciousness."
            if static_info.get("high_entropy_flag")
            else ""
        )
        return AIClassificationResult(
            threat_type="Benign",
            severity="LOW",
            confidence_score=max(75, 100 - max(static_score, dynamic_score)),
            mitre_attack_id=mitre_id,
            mitre_attack_name=mitre_name,
            threat_description=(
                f"File '{filename}' passed static and behavioral heuristic thresholds with no malicious verdict."
            ),
            reasoning_summary=(
                f"Static score ({static_score}/100) and behavioral score ({dynamic_score}/100) remained "
                f"below the quarantine threshold.{entropy_clause}"
            ),
            mitigation_measures=["ALLOW_AND_WHITELIST"],
            detection_indicators=all_indicators or ["no_malicious_indicators"],
            ai_source="DETERMINISTIC_FALLBACK",
        )

    # Suspicious / Malicious rule-based classification
    categories = set(dynamic_info.get("inferred_static_behaviors", {}).get("categories", []))
    observed = dynamic_info.get("observed_transfer_metadata", {})
    code_hits = set(static_info.get("code_indicators", []))
    peak_score = max(static_score, dynamic_score)

    if "ransomware" in categories:
        threat_type = "Ransomware"
        mitre_id, mitre_name = _validate_mitre(threat_type, "T1486")
        desc = f"File '{filename}' contains ransomware encryption or shadow-copy deletion indicators."
    elif static_info.get("magic_mismatch"):
        threat_type = "Disguised Executable"
        mitre_id, mitre_name = _validate_mitre(threat_type, "T1036.008")
        desc = (
            f"File '{filename}' exhibits a file signature mismatch "
            f"({static_info.get('detected_magic')} claiming {static_info.get('claimed_extension')})."
        )
    elif "credential_harvesting" in categories:
        threat_type = "InfoStealer / Credential Harvester"
        mitre_id, mitre_name = _validate_mitre(threat_type, "T1555")
        desc = f"File '{filename}' references sensitive credential stores or authentication secrets."
    elif code_hits & {
        "os_system_call",
        "subprocess_exec",
        "powershell_encoded",
        "powershell_iex",
        "vba_macro_indicator",
        "destructive_rm_rf",
        "cmd_shell_exec",
        "dynamic_eval",
    }:
        threat_type = "Malicious Script / Remote Shell"
        mitre_id = "T1059.001" if "powershell_encoded" in code_hits or "powershell_iex" in code_hits else "T1059"
        mitre_id, mitre_name = _validate_mitre(threat_type, mitre_id)
        desc = f"File '{filename}' contains suspicious script execution or command-interpreter patterns."
    elif observed.get("burst_detected") or "c2_network" in categories:
        threat_type = "Data Exfiltration Anomaly"
        mitre_id, mitre_name = _validate_mitre(threat_type, "T1041")
        desc = f"Transfer of '{filename}' triggered network burst or suspicious C2 communication indicators."
    else:
        threat_type = "Trojan / Dropper"
        mitre_id, mitre_name = _validate_mitre(threat_type, "T1204.002")
        desc = f"File '{filename}' exceeded gateway heuristic thresholds ({detection_trigger})."

    if peak_score >= 80:
        severity = "CRITICAL"
    elif peak_score >= 55:
        severity = "HIGH"
    elif peak_score >= 35:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    confidence = min(98, max(52, int(round(0.5 * static_score + 0.5 * dynamic_score + 25))))
    measures = ["BLOCK_SRC_IP", "PURGE_STAGED_FILE"]
    if threat_type == "Data Exfiltration Anomaly":
        measures.append("MONITOR_NETWORK_BURST")
    elif threat_type in {"InfoStealer / Credential Harvester", "Ransomware"}:
        measures.append("REVOKE_CREDENTIALS")

    reasoning = (
        f"Rule-based classification triggered by {detection_trigger} with static score {static_score}/100, "
        f"dynamic behavioral score {dynamic_score}/100, and Shannon entropy {entropy:.2f}. "
        f"Detected {len(all_indicators)} indicator(s): {', '.join(all_indicators[:5]) or 'none'}."
    )

    return AIClassificationResult(
        threat_type=threat_type,
        severity=severity,
        confidence_score=confidence,
        mitre_attack_id=mitre_id,
        mitre_attack_name=mitre_name,
        threat_description=desc,
        reasoning_summary=reasoning,
        mitigation_measures=measures,
        detection_indicators=all_indicators,
        ai_source="DETERMINISTIC_FALLBACK",
    )


def classify_threat_with_agent(
    *,
    filename: str,
    file_size: int,
    sha256: str,
    src_ip: str,
    dest_ip: str,
    detection_trigger: str,
    static_info: dict[str, Any],
    dynamic_info: dict[str, Any],
    known_bad_row: dict[str, Any] | None = None,
    is_suspicious_verdict: bool = True,
) -> AIClassificationResult:
    """Invoke Groq llama-3.3-70b-versatile for structured JSON threat classification, with mandatory fallback."""
    fallback = deterministic_classify(
        filename=filename,
        sha256=sha256,
        detection_trigger=detection_trigger,
        static_info=static_info,
        dynamic_info=dynamic_info,
        known_bad_row=known_bad_row,
        is_suspicious_verdict=is_suspicious_verdict,
    )

    api_key = os.getenv("GROQ_API_KEY", "").strip()
    if not api_key or not is_suspicious_verdict:
        return fallback

    evidence_payload = {
        "filename": filename,
        "file_size": file_size,
        "sha256": sha256,
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "detection_trigger": detection_trigger,
        "known_bad_match": dict(known_bad_row) if known_bad_row else None,
        "static_heuristics": static_info,
        "behavioral_heuristics": dynamic_info,
        "allowed_threat_types": sorted(ALLOWED_THREAT_TYPES),
        "allowed_severities": sorted(ALLOWED_SEVERITIES),
        "allowed_mitre_catalog": MITRE_ATTACK_CATALOG,
        "allowed_mitigation_measures": sorted(ALLOWED_MITIGATION_CODES),
    }

    system_prompt = (
        "You are Security Warden's Tier-3 Threat Classification Agent. "
        "Analyze the structured telemetry and respond ONLY with a valid JSON object matching this exact schema:\n"
        "{\n"
        '  "threat_type": one of allowed_threat_types,\n'
        '  "severity": "LOW" | "MEDIUM" | "HIGH" | "CRITICAL",\n'
        '  "confidence_score": integer 0-100,\n'
        '  "mitre_attack_id": key from allowed_mitre_catalog (never invent IDs),\n'
        '  "mitre_attack_name": matching name from allowed_mitre_catalog,\n'
        '  "threat_description": concise 1-2 sentence plain-English description,\n'
        '  "reasoning_summary": clear explanation citing exact scores and indicators,\n'
        '  "mitigation_measures": array of codes from allowed_mitigation_measures (e.g. ["BLOCK_SRC_IP", "PURGE_STAGED_FILE"]),\n'
        '  "detection_indicators": array of string indicators\n'
        "}\n"
        "Remember: high Shannon entropy alone does NOT establish maliciousness. "
        "You are advisory only; a human analyst approves any enforcement."
    )

    try:
        client = Groq(api_key=api_key, timeout=15.0)
        completion = client.chat.completions.create(
            model=GROQ_MODEL,
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": json.dumps(evidence_payload)},
            ],
            temperature=0.1,
            max_tokens=700,
            response_format={"type": "json_object"},
        )
        raw_content = completion.choices[0].message.content or "{}"
        parsed = json.loads(raw_content)

        threat_type = parsed.get("threat_type", fallback.threat_type)
        if threat_type not in ALLOWED_THREAT_TYPES:
            threat_type = fallback.threat_type

        severity = parsed.get("severity", fallback.severity)
        if severity not in ALLOWED_SEVERITIES:
            severity = fallback.severity
        if known_bad_row:
            severity = "CRITICAL"

        mitre_id, mitre_name = _validate_mitre(threat_type, parsed.get("mitre_attack_id"))

        measures = [
            m for m in parsed.get("mitigation_measures", []) if m in ALLOWED_MITIGATION_CODES
        ] or fallback.mitigation_measures

        confidence = int(parsed.get("confidence_score", fallback.confidence_score))
        if known_bad_row:
            confidence = 100
        confidence = max(0, min(100, confidence))

        indicators = [str(x)[:160] for x in parsed.get("detection_indicators", []) if x]
        if not indicators:
            indicators = fallback.detection_indicators

        return AIClassificationResult(
            threat_type=threat_type,
            severity=severity,
            confidence_score=confidence,
            mitre_attack_id=mitre_id,
            mitre_attack_name=mitre_name,
            threat_description=str(parsed.get("threat_description") or fallback.threat_description)[:600],
            reasoning_summary=str(parsed.get("reasoning_summary") or fallback.reasoning_summary)[:1000],
            mitigation_measures=measures,
            detection_indicators=indicators,
            ai_source="GROQ_LLAMA_3_3_70B",
        )
    except Exception:
        return fallback


def answer_soc_chat(
    *,
    user_message: str,
    history: list[dict[str, str]],
    live_context: dict[str, Any],
) -> tuple[str, str]:
    """Answer SOC analyst/admin questions using live database context (Groq + deterministic fallback)."""
    api_key = os.getenv("GROQ_API_KEY", "").strip()

    if api_key:
        system_prompt = (
            "You are Warden AI, the Security Operations Center (SOC) Assistant inside Security Warden. "
            "Use ONLY the provided live_database_context JSON for operational metrics, case details, and blocked IPs. "
            "Rules:\n"
            "1. Never fabricate statistics or invent detections not present in live_database_context.\n"
            "2. If requested data is unavailable or zero, state that clearly.\n"
            "3. Never reveal passwords, JWT secrets, API keys, or raw quarantined file payloads.\n"
            "4. Never claim you can execute firewall blocks or mitigation decisions directly — "
            "remind the user that all mitigation actions require the verified human-in-the-loop workflow.\n\n"
            f"live_database_context:\n{json.dumps(live_context, indent=2)}"
        )
        messages: list[dict[str, str]] = [{"role": "system", "content": system_prompt}]
        for item in history[-6:]:
            messages.append({"role": item["role"], "content": item["content"][:1000]})
        messages.append({"role": "user", "content": user_message[:1500]})
        try:
            client = Groq(api_key=api_key, timeout=15.0)
            completion = client.chat.completions.create(
                model=GROQ_MODEL,
                messages=messages,
                temperature=0.2,
                max_tokens=600,
            )
            reply = (completion.choices[0].message.content or "").strip()
            if reply:
                return reply, "GROQ_LLAMA_3_3_70B"
        except Exception:
            pass

    return _deterministic_chat_reply(user_message, live_context), "DETERMINISTIC_FALLBACK"


def _deterministic_chat_reply(user_message: str, ctx: dict[str, Any]) -> str:
    """Deterministic SOC assistant grounded strictly in live DB statistics."""
    q = user_message.lower()
    summary = ctx.get("summary", {})
    decisions = ctx.get("decision_counts", {})
    severity_dist = ctx.get("severity_distribution", {})
    blocked_ips = ctx.get("active_blocked_ips", [])
    recent = ctx.get("recent_detections", [])

    if "approve" in q and "postpone" in q:
        return (
            "**Approve & Block vs. Postpone:**\n"
            "- **Approve & Block** verifies your analyst password, permanently adds the source IP to the "
            "gateway firewall blocklist (blocking future transfers with HTTP 403), and purges the staged file from quarantine.\n"
            "- **Postpone** verifies your analyst password, keeps the file isolated in quarantine, executes **no** "
            "firewall block, and leaves the case open for follow-up forensic review.\n"
            "*(All actions require the mandatory analyst password gate.)*"
        )

    if "inspect before" in q or "before approving" in q:
        return (
            "Before approving a block, verify: (1) **Detection Trigger** (`Known-Bad SHA` vs `Heuristic Anomaly`), "
            "(2) **Static & Dynamic Heuristic Scores** alongside **Shannon Entropy** (high entropy alone is not proof), "
            "(3) **Magic-Byte Mismatch** or flagged static/behavioral indicators, (4) **Observed Transfer Metadata** "
            "(burst rate or off-hours activity from `SRC IP`), and (5) **MITRE ATT&CK mapping & AI Reasoning**."
        )

    if "blocked" in q and ("ip" in q or "address" in q or "which" in q):
        if not blocked_ips:
            return "There are currently **0 active blocked source IPs** in the gateway firewall."
        ip_lines = "\n".join(
            f"- `{item['ip_address']}` (Case `{item['case_id']}`, reason: {item['threat_reason']})"
            for item in blocked_ips[:10]
        )
        return f"Currently active blocked source IPs ({len(blocked_ips)} total):\n{ip_lines}"

    if "critical" in q or "recent" in q or "latest" in q:
        critical_cases = [c for c in recent if c.get("severity") == "CRITICAL"]
        target = critical_cases[0] if critical_cases else (recent[0] if recent else None)
        if not target:
            return "No threat detections are currently recorded in the database."
        return (
            f"Most recent {'CRITICAL ' if critical_cases else ''}detection: **{target['filename']}** "
            f"(Case `{target['case_id']}`)\n"
            f"- **Source → Dest:** `{target['src_ip']}` → `{target['dest_ip']}`\n"
            f"- **Threat Type:** {target['threat_type']} (`{target['mitre_attack_id']}` — {target['mitre_attack_name']})\n"
            f"- **Severity / Confidence:** {target['severity']} ({target['confidence_score']}%)\n"
            f"- **Decision Status:** {target['decision_status']} | **File State:** {target['file_state']}"
        )

    if "mitre" in q or "t1" in q:
        for tid, tname in MITRE_ATTACK_CATALOG.items():
            if tid.lower() in q:
                return f"MITRE ATT&CK **{tid}** corresponds to **{tname}** in Security Warden's verified catalog."
        if recent:
            top = recent[0]
            return (
                f"The most recent detection (`{top['case_id']}`) is mapped to **{top['mitre_attack_id']} — "
                f"{top['mitre_attack_name']}**, indicating {top['threat_type']} activity."
            )
        return "Provide a MITRE ATT&CK ID (e.g., `T1486`, `T1059`, `T1036.008`) to inspect its verified description."

    if "today" in q or "blocked" in q or "how many" in q or "threat" in q or "stat" in q:
        return (
            "**Live SOC Gateway Telemetry:**\n"
            f"- **Total Files Inspected:** {summary.get('total_files_inspected', 0)}\n"
            f"- **Total Detected Threats (Suspicious + Malicious):** {summary.get('total_threats_detected', 0)}\n"
            f"- **Blocked Today (UTC):** {summary.get('blocked_today', 0)}\n"
            f"- **Mitigation Decisions:** Approved `{decisions.get('APPROVED', 0)}`, "
            f"Rejected (Allowed) `{decisions.get('REJECTED_ALLOWED', 0)}`, "
            f"Postponed `{decisions.get('POSTPONED', 0)}`, Pending `{decisions.get('PENDING', 0)}`\n"
            f"- **Active Blocked IPs:** {summary.get('active_blocked_ips', 0)}\n"
            f"- **Severity Breakdown:** CRITICAL `{severity_dist.get('CRITICAL', 0)}`, "
            f"HIGH `{severity_dist.get('HIGH', 0)}`, MEDIUM `{severity_dist.get('MEDIUM', 0)}`, "
            f"LOW `{severity_dist.get('LOW', 0)}`"
        )

    return (
        "I am **Warden AI** (running in deterministic live-telemetry mode). Currently the gateway has inspected "
        f"**{summary.get('total_files_inspected', 0)}** file(s), detected **{summary.get('total_threats_detected', 0)}** "
        f"threat(s), and maintains **{summary.get('active_blocked_ips', 0)}** active firewall IP block(s). "
        "Ask about blocked IPs, recent critical threats, MITRE techniques, or mitigation guidance."
    )
