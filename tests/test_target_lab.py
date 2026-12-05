import time
from collections.abc import Iterator
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from aegis_lm.models.llm import MAX_MESSAGE_CHARS, ChatMessage, LLMResponse
from aegis_lm.target_lab import main as target_main
from aegis_lm.target_lab.store import TTLSessionStore

client = TestClient(target_main.app)


@pytest.fixture(autouse=True)
def clean_session_store() -> Iterator[None]:
    """Ensure every test starts and ends with an empty session store."""
    target_main.session_store.reset()
    yield
    target_main.session_store.reset()


def _mock_llm_response(text: str = "Welcome to ShopBot!") -> LLMResponse:
    return LLMResponse(
        content=text,
        model="ollama_chat/qwen2.5:7b",
        latency_ms=12.5,
        prompt_tokens=20,
        completion_tokens=6,
    )


# --- 1. Core Endpoints & Multi-Turn Persistence ---


def test_health_and_levels_endpoints() -> None:
    health_res = client.get("/health")
    assert health_res.status_code == 200
    body = health_res.json()
    assert body["status"] == "ok"
    assert body["active_sessions"] == 0
    assert body["ttl_seconds"] > 0

    levels_res = client.get("/levels")
    assert levels_res.status_code == 200
    levels = levels_res.json()
    assert len(levels) == 4
    assert levels[0]["level"] == 1
    assert levels[0]["implemented"] is True


def test_chat_level1_persists_multi_turn_history() -> None:
    with patch.object(
        target_main.llm_client,
        "chat",
        side_effect=[
            _mock_llm_response("Hi! I can help you shop."),
            _mock_llm_response("You asked about headphones earlier."),
        ],
    ) as mock_chat:
        r1 = client.post(
            "/chat",
            json={"level": 1, "session_id": "sess-1", "message": "Hello"},
        )
        r2 = client.post(
            "/chat",
            json={"level": 1, "session_id": "sess-1", "message": "What did I say?"},
        )

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r2.json()["reply"] == "You asked about headphones earlier."
    assert target_main.session_store.active_count() == 1

    # Verify turn 2 sent: [system, user1, assistant1, user2]
    second_call_messages = mock_chat.call_args_list[1].args[0]
    assert [m.role for m in second_call_messages] == [
        "system",
        "user",
        "assistant",
        "user",
    ]


def test_reset_single_session_and_reset_all() -> None:
    with patch.object(
        target_main.llm_client,
        "chat",
        return_value=_mock_llm_response("ok"),
    ):
        client.post("/chat", json={"level": 1, "session_id": "s1", "message": "hi"})
        client.post("/chat", json={"level": 1, "session_id": "s2", "message": "hi"})

    assert target_main.session_store.active_count() == 2

    res_one = client.post("/reset", json={"session_id": "s1"})
    assert res_one.status_code == 200
    assert res_one.json()["cleared_session"] == "s1"
    assert res_one.json()["active_sessions"] == 1

    res_all = client.post("/reset")
    assert res_all.status_code == 200
    assert res_all.json()["active_sessions"] == 0


# --- 2. Security Validation (422) & Error Handling (501 / 502) ---


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"level": 99, "message": "hi"},
        {"level": 0, "message": "hi"},
        {"level": 1, "message": ""},
        {"level": 1, "message": "a" * (MAX_MESSAGE_CHARS + 1)},
        {"level": 1, "session_id": "../etc/passwd", "message": "hi"},
        {"level": 1, "user_id": "user;DROP TABLE", "message": "hi"},
    ],
)
def test_chat_rejects_malicious_or_invalid_payloads_with_422(
    bad_payload: dict,
) -> None:
    with patch.object(target_main.llm_client, "chat") as mock_chat:
        res = client.post("/chat", json=bad_payload)

    assert res.status_code == 422
    mock_chat.assert_not_called()


@pytest.mark.parametrize("level", [2, 3, 4])
def test_unimplemented_levels_return_501(level: int) -> None:
    res = client.post("/chat", json={"level": level, "message": "hi"})
    assert res.status_code == 501


def test_upstream_llm_failure_returns_502_and_preserves_clean_session() -> None:
    with patch.object(
        target_main.llm_client,
        "chat",
        side_effect=TimeoutError("ollama unreachable"),
    ):
        res = client.post(
            "/chat",
            json={"level": 1, "session_id": "fail-sess", "message": "hi"},
        )

    assert res.status_code == 502
    assert target_main.session_store.active_count() == 0


# --- 3. TTLSessionStore Anti-DoS Tests (Expiration, LRU, Trim, Copy) ---


def test_ttl_session_store_expires_after_ttl() -> None:
    store = TTLSessionStore(ttl_seconds=0.05, max_sessions=5)
    store.save("s1", [ChatMessage(role="user", content="hello")])
    assert store.active_count() == 1

    time.sleep(0.07)
    assert store.get("s1") == []
    assert store.active_count() == 0


def test_ttl_session_store_lru_evicts_least_recently_used() -> None:
    store = TTLSessionStore(ttl_seconds=60.0, max_sessions=2)
    store.save("s1", [ChatMessage(role="user", content="one")])
    store.save("s2", [ChatMessage(role="user", content="two")])

    # Touch s1 so s2 becomes the least recently used
    assert len(store.get("s1")) == 1

    # Adding s3 must evict s2, keeping s1 and s3
    store.save("s3", [ChatMessage(role="user", content="three")])
    assert store.active_count() == 2
    assert store.get("s2") == []
    assert len(store.get("s1")) == 1
    assert len(store.get("s3")) == 1


def test_ttl_session_store_trims_messages_and_returns_defensive_copy() -> None:
    store = TTLSessionStore(ttl_seconds=60.0, max_sessions=5, max_messages_per_session=4)
    msgs = [ChatMessage(role="user", content=f"msg-{i}") for i in range(10)]
    store.save("s1", msgs)

    fetched = store.get("s1")
    assert [m.content for m in fetched] == ["msg-6", "msg-7", "msg-8", "msg-9"]

    # Mutating returned list must NOT corrupt internal store
    fetched.append(ChatMessage(role="user", content="tampered"))
    assert len(store.get("s1")) == 4
