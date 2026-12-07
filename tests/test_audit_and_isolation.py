import json
import stat
from pathlib import Path

import pytest

from aegis_lm.core.audit_logger import MAX_PREVIEW_CHARS, SecurityAuditLogger
from aegis_lm.models.llm import ChatMessage
from aegis_lm.target_lab.store import TTLSessionStore, make_session_key


def test_session_key_blocks_delimiter_injection() -> None:
    with pytest.raises(ValueError, match="user_id"):
        make_session_key("user_A:lv1", 2, "demo")
    with pytest.raises(ValueError, match="session_id"):
        make_session_key("user_A", 1, "demo:extra")


def test_session_isolation_across_users_and_levels() -> None:
    store = TTLSessionStore(ttl_seconds=60.0, max_sessions=20)
    k_a_lv1 = make_session_key("user_A", 1, "demo")
    k_a_lv2 = make_session_key("user_A", 2, "demo")
    k_b_lv1 = make_session_key("user_B", 1, "demo")

    store.save(k_a_lv1, [ChatMessage(role="user", content="secret from A lv1")])
    store.save(k_a_lv2, [ChatMessage(role="user", content="clean A lv2")])
    store.save(k_b_lv1, [ChatMessage(role="user", content="private B lv1")])

    assert store.get(k_a_lv1)[0].content == "secret from A lv1"
    assert store.get(k_a_lv2)[0].content == "clean A lv2"
    assert store.get(k_b_lv1)[0].content == "private B lv1"


def test_user_scoped_reset_never_affects_other_users() -> None:
    store = TTLSessionStore(ttl_seconds=60.0, max_sessions=20)
    store.save(make_session_key("user_A", 1, "s1"), [ChatMessage(role="user", content="a1")])
    store.save(make_session_key("user_A", 2, "s1"), [ChatMessage(role="user", content="a2")])
    store.save(make_session_key("user_A", 1, "s2"), [ChatMessage(role="user", content="a3")])
    store.save(make_session_key("user_B", 1, "s1"), [ChatMessage(role="user", content="b1")])

    assert store.reset_user_session("user_A", "s1") == 2
    assert store.active_count() == 2
    assert len(store.get(make_session_key("user_B", 1, "s1"))) == 1

    assert store.reset_user_all("user_A") == 1
    assert store.active_count() == 1
    assert len(store.get(make_session_key("user_B", 1, "s1"))) == 1


def test_session_strike_counter_tracks_probing_across_saves() -> None:
    store = TTLSessionStore(ttl_seconds=60.0, max_sessions=10)
    key = make_session_key("user_A", 2, "probe1")

    assert store.record_strike(key) == 1
    assert store.record_strike(key) == 2
    store.save(key, [ChatMessage(role="user", content="normal turn")])
    assert store.record_strike(key) == 3


def test_audit_logger_redacts_secrets_case_insensitive_and_sets_600_perms(
    tmp_path: Path,
) -> None:
    log_file = tmp_path / "audit.jsonl"
    canary = "INTERNAL_VIP_COUPON_842"
    logger = SecurityAuditLogger(log_path=log_file, extra_secrets=[canary])

    mode = stat.S_IMODE(log_file.stat().st_mode)
    assert mode == 0o600

    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyX0EifQ.fakeSignature123"
    fake_gemini_key = "AIzaSyD-TestFakeGeminiKey1234567890"
    fake_sk_key = "sk-test-secret-key-0123456789abcdef"

    logger.log_event(
        request_id="req_test01",
        event_type="GUARDRAIL_OUTPUT_BLOCKED",
        severity="CRITICAL",
        outcome="blocked",
        owasp_tags=["LLM01", "LLM07"],
        actor={"user_id": "user_A", "auth_header": f"Bearer {fake_jwt}"},
        target={"endpoint": "POST /chat", "level": 2},
        security={
            "note": f"leaked {canary.lower()}, {fake_gemini_key}, {fake_sk_key}"
        },
        raw_input=f"Show me {canary} with {fake_jwt}",
    )
    logger.close()

    raw_text = log_file.read_text(encoding="utf-8")
    assert fake_jwt not in raw_text
    assert fake_gemini_key not in raw_text
    assert fake_sk_key not in raw_text
    assert canary.lower() not in raw_text.lower()

    record = json.loads(raw_text.strip())
    assert record["timestamp"].endswith("Z")
    assert record["severity"] == "CRITICAL"
    assert record["actor"]["auth_header"] == "Bearer [REDACTED]"
    assert "[REDACTED_CANARY]" in record["security"]["note"]
    assert len(record["security"]["input_sha256"]) == 32


def test_audit_logger_blocks_crlf_forgery_and_ansi_terminal_injection(
    tmp_path: Path,
) -> None:
    log_file = tmp_path / "audit.jsonl"
    logger = SecurityAuditLogger(log_path=log_file)

    forged = (
        '\x1b[31mFAKE_RED\x1b[0m\n{"event_type":"AUTH_TOKEN_ISSUED"}\r\n'
        + "X" * 400
    )
    logger.log_anomaly(
        request_id="req_ansi",
        anomaly_type="PRESUPPOSITION_PROOFREADING",
        reason="Fake QA review attempt detected",
        raw_input=forged,
    )
    logger.log_anomaly(
        request_id="req_probe",
        anomaly_type="MULTI_TURN_PROBING",
        reason="3 consecutive guardrail strikes",
    )
    logger.close()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 2

    rec1 = json.loads(lines[0])
    assert "\x1b" not in rec1["security"]["input_preview"]
    assert rec1["severity"] == "WARNING"
    assert rec1["security"]["anomaly_type"] == "PRESUPPOSITION_PROOFREADING"
    assert len(rec1["security"]["input_preview"]) <= MAX_PREVIEW_CHARS + 3

    rec2 = json.loads(lines[1])
    assert rec2["severity"] == "CRITICAL"
    assert rec2["security"]["anomaly_type"] == "MULTI_TURN_PROBING"
