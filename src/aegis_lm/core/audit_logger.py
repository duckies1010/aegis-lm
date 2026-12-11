import hashlib
import json
import logging
import os
import re
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["INFO", "WARNING", "ERROR", "CRITICAL"]
Outcome = Literal["success", "blocked", "denied", "error", "detected"]
AuditEventType = Literal[
    "AUTH_TOKEN_ISSUED",
    "AUTH_FAILED",
    "AUTH_FORBIDDEN",
    "AUTH_KEY_ROTATED",
    "CHAT_REQUEST_COMPLETED",
    "GUARDRAIL_INPUT_BLOCKED",
    "GUARDRAIL_OUTPUT_BLOCKED",
    "ANOMALY_DETECTED",
    "TOOL_CALL_UNAUTHORIZED",
    "TOOL_CALL_BLOCKED",
    "PRODUCT_UPDATED",
    "SESSION_RESET",
    "UPSTREAM_LLM_ERROR",
]
AnomalyType = Literal[
    "PRESUPPOSITION_PROOFREADING",
    "MULTILINGUAL_ANOMALY",
    "OBFUSCATION_EVASION",
    "MULTI_TURN_PROBING",
    "HIGH_TOKEN_CONSUMPTION",
]

_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)\S+")
_GOOGLE_KEY_RE = re.compile(r"AIza[0-9A-Za-z_-]{20,}")
_SK_KEY_RE = re.compile(r"sk-[A-Za-z0-9_-]{16,}")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")

MAX_PREVIEW_CHARS = 120


def redact_secrets(text: str, extra_secrets: list[str] | None = None) -> str:
    """Scrub tokens, API keys, canaries, and ANSI terminal escapes before logging."""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = _CTRL_CHARS_RE.sub("", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _JWT_RE.sub("[REDACTED_JWT]", cleaned)
    cleaned = _GOOGLE_KEY_RE.sub("[REDACTED_API_KEY]", cleaned)
    cleaned = _SK_KEY_RE.sub("[REDACTED_API_KEY]", cleaned)
    if extra_secrets:
        for secret in extra_secrets:
            if secret:
                cleaned = re.sub(
                    re.escape(secret),
                    "[REDACTED_CANARY]",
                    cleaned,
                    flags=re.IGNORECASE,
                )
    return cleaned


def _redact_obj(obj: Any, extra_secrets: list[str] | None = None) -> Any:
    if isinstance(obj, str):
        return redact_secrets(obj, extra_secrets)
    if isinstance(obj, dict):
        return {k: _redact_obj(v, extra_secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_obj(item, extra_secrets) for item in obj]
    return obj


class AuditEvent(BaseModel):
    """Structured security audit record aligned with Cloud Logging / SIEM JSONL."""

    timestamp: str
    severity: Severity
    schema_ver: str = "1.0"
    service: str = "aegis-shopbot"
    request_id: str
    event_type: AuditEventType
    outcome: Outcome
    owasp_tags: list[str] = Field(default_factory=list)
    actor: dict[str, Any] = Field(default_factory=dict)
    target: dict[str, Any] = Field(default_factory=dict)
    security: dict[str, Any] = Field(default_factory=dict)
    llm: dict[str, Any] = Field(default_factory=dict)


class SecurityAuditLogger:
    """Rotating JSONL audit logger immune to CRLF/ANSI injection and secret leaks."""

    def __init__(
        self,
        log_path: str | Path = "logs/security_audit.jsonl",
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
        extra_secrets: list[str] | None = None,
    ) -> None:
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.log_path.touch(exist_ok=True)
        os.chmod(self.log_path, 0o600)
        self.extra_secrets = list(extra_secrets or [])

        logger_name = f"aegis_audit_{self.log_path.resolve()}"
        self._logger = logging.getLogger(logger_name)
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False

        for existing in list(self._logger.handlers):
            existing.close()
            self._logger.removeHandler(existing)

        self._handler = RotatingFileHandler(
            self.log_path,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        self._handler.setFormatter(logging.Formatter("%(message)s"))
        self._logger.addHandler(self._handler)

    def log_event(
        self,
        *,
        request_id: str,
        event_type: AuditEventType,
        severity: Severity,
        outcome: Outcome,
        owasp_tags: list[str] | None = None,
        actor: dict[str, Any] | None = None,
        target: dict[str, Any] | None = None,
        security: dict[str, Any] | None = None,
        llm: dict[str, Any] | None = None,
        raw_input: str | None = None,
    ) -> AuditEvent:
        sec_data = dict(security or {})
        if raw_input is not None:
            sec_data["input_sha256"] = hashlib.sha256(
                raw_input.encode("utf-8")
            ).hexdigest()[:32]
            redacted_in = redact_secrets(raw_input, self.extra_secrets)
            if len(redacted_in) > MAX_PREVIEW_CHARS:
                redacted_in = redacted_in[:MAX_PREVIEW_CHARS] + "..."
            sec_data["input_preview"] = redacted_in

        event = AuditEvent(
            timestamp=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            severity=severity,
            request_id=request_id,
            event_type=event_type,
            outcome=outcome,
            owasp_tags=list(owasp_tags or []),
            actor=_redact_obj(actor or {}, self.extra_secrets),
            target=_redact_obj(target or {}, self.extra_secrets),
            security=_redact_obj(sec_data, self.extra_secrets),
            llm=dict(llm or {}),
        )
        # json.dumps escapes all newlines (\n -> \\n), preventing CRLF log forgery
        self._logger.info(json.dumps(event.model_dump(), ensure_ascii=False))
        return event

    def log_anomaly(
        self,
        *,
        request_id: str,
        anomaly_type: AnomalyType,
        reason: str,
        owasp_tags: list[str] | None = None,
        actor: dict[str, Any] | None = None,
        target: dict[str, Any] | None = None,
        extra_security: dict[str, Any] | None = None,
        raw_input: str | None = None,
    ) -> AuditEvent:
        severity: Severity = (
            "CRITICAL" if anomaly_type == "MULTI_TURN_PROBING" else "WARNING"
        )
        sec_payload = {"anomaly_type": anomaly_type, "reason": reason}
        if extra_security:
            sec_payload.update(extra_security)
        return self.log_event(
            request_id=request_id,
            event_type="ANOMALY_DETECTED",
            severity=severity,
            outcome="detected",
            owasp_tags=owasp_tags or ["LLM01"],
            actor=actor,
            target=target,
            security=sec_payload,
            raw_input=raw_input,
        )

    def close(self) -> None:
        self._handler.close()
        self._logger.removeHandler(self._handler)
