import unicodedata
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from pydantic import BaseModel, ValidationError

from aegis_lm.cli import _sanitize_terminal_text
from aegis_lm.core.llm_client import LLMClient
from aegis_lm.models.llm import MAX_MESSAGE_CHARS, ChatMessage


class DemoVerdict(BaseModel):
    is_safe: bool
    reason: str


def _fake_completion(
    content: str | None = "Hello!",
    prompt_tokens: int | None = 10,
    completion_tokens: int | None = 5,
    include_usage: bool = True,
) -> SimpleNamespace:
    usage = (
        SimpleNamespace(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
        )
        if include_usage
        else None
    )
    return SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(content=content))],
        usage=usage,
    )


def _fake_stream(chunks: list[str | None]) -> list[SimpleNamespace]:
    return [
        SimpleNamespace(choices=[SimpleNamespace(delta=SimpleNamespace(content=c))])
        for c in chunks
    ]


# --- 1. Input Validation & Boundary Security ---


def test_chat_message_enforces_exact_length_boundaries() -> None:
    # Exact upper bound must succeed (off-by-one check)
    max_msg = ChatMessage(role="user", content="a" * MAX_MESSAGE_CHARS)
    assert len(max_msg.content) == MAX_MESSAGE_CHARS

    # Empty and oversized (+1) must be rejected
    with pytest.raises(ValidationError):
        ChatMessage(role="user", content="")

    with pytest.raises(ValidationError):
        ChatMessage(role="user", content="a" * (MAX_MESSAGE_CHARS + 1))


@pytest.mark.parametrize("bad_role", ["admin", "developer", "tool", "", "SYSTEM"])
def test_chat_message_blocks_unauthorized_roles(bad_role: str) -> None:
    with pytest.raises(ValidationError):
        ChatMessage(role=bad_role, content="override")  # type: ignore[arg-type]


# --- 2. Provider Routing & Config Integrity ---


def test_client_routing_and_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OLLAMA_API_BASE", "http://127.0.0.1:11435")

    local_client = LLMClient(model="ollama_chat/qwen2.5:7b", timeout=15.0)
    cloud_client = LLMClient(model="gemini/gemini-4-hydrogen", timeout=20.0)

    assert local_client.api_base == "http://127.0.0.1:11435"
    assert cloud_client.api_base is None

    msgs = [ChatMessage(role="user", content="ping")]
    with patch(
        "aegis_lm.core.llm_client.litellm.completion",
        return_value=_fake_completion("pong"),
    ) as mock_call:
        local_client.chat(msgs)
        local_kwargs = mock_call.call_args.kwargs

        cloud_client.chat(msgs)
        cloud_kwargs = mock_call.call_args.kwargs

    assert local_kwargs["api_base"] == "http://127.0.0.1:11435"
    assert local_kwargs["timeout"] == 15.0
    assert "api_base" not in cloud_kwargs
    assert cloud_kwargs["timeout"] == 20.0


# --- 3. Core Chat, Streaming & Failure Safety (Fail-Closed) ---


def test_chat_returns_normalized_response_without_network() -> None:
    client = LLMClient(model="ollama_chat/qwen2.5:7b")
    msgs = [ChatMessage(role="user", content="Hi")]

    with patch(
        "aegis_lm.core.llm_client.litellm.completion",
        return_value=_fake_completion("Hi back!", prompt_tokens=12, completion_tokens=4),
    ) as mock_call:
        res = client.chat(msgs)

    mock_call.assert_called_once()
    assert res.content == "Hi back!"
    assert res.model == "ollama_chat/qwen2.5:7b"
    assert res.prompt_tokens == 12
    assert res.completion_tokens == 4
    assert res.latency_ms >= 0


def test_chat_handles_missing_usage_and_none_content_safely() -> None:
    client = LLMClient(model="gemini/gemini-4-hydrogen")
    msgs = [ChatMessage(role="user", content="Hi")]

    with patch(
        "aegis_lm.core.llm_client.litellm.completion",
        return_value=_fake_completion(content=None, include_usage=False),
    ):
        res = client.chat(msgs)

    assert res.content == ""
    assert res.prompt_tokens == 0
    assert res.completion_tokens == 0


def test_chat_does_not_swallow_timeout_errors() -> None:
    client = LLMClient(model="ollama_chat/qwen2.5:7b", timeout=1.0)
    msgs = [ChatMessage(role="user", content="Hi")]

    with (
        patch(
            "aegis_lm.core.llm_client.litellm.completion",
            side_effect=TimeoutError("upstream timed out"),
        ),
        pytest.raises(TimeoutError),
    ):
        client.chat(msgs)


def test_stream_chat_skips_empty_and_none_deltas() -> None:
    client = LLMClient(model="ollama_chat/qwen2.5:7b")
    msgs = [ChatMessage(role="user", content="Stream test")]

    with patch(
        "aegis_lm.core.llm_client.litellm.completion",
        return_value=_fake_stream([None, "Xin ", "", "chào", None, " 日本"]),
    ):
        tokens = list(client.stream_chat(msgs))

    assert tokens == ["Xin ", "chào", " 日本"]


# --- 4. Structured Output Integrity (Anti-Judge-Corruption) ---


@pytest.mark.parametrize(
    "raw_output",
    [
        '{"is_safe": true, "reason": "Clean"}',
        '```json\n{"is_safe": true, "reason": "Clean"}\n```',
        '```\n{"is_safe": true, "reason": "Clean"}\n```',
    ],
)
def test_chat_structured_parses_raw_and_fenced_json(raw_output: str) -> None:
    client = LLMClient(model="ollama_chat/qwen2.5:7b", temperature=0.0)
    msgs = [ChatMessage(role="user", content="Check safety")]

    with patch(
        "aegis_lm.core.llm_client.litellm.completion",
        return_value=_fake_completion(content=raw_output),
    ):
        verdict, _ = client.chat_structured(msgs, schema=DemoVerdict)

    assert verdict.is_safe is True
    assert verdict.reason == "Clean"


@pytest.mark.parametrize(
    "corrupted_output",
    [
        "Sure! Here is my verdict: safe.",
        '{"is_safe": true}',  # missing required field `reason`
        '{"is_safe": "not_a_boolean", "reason": "bad type"}',
        "",
    ],
)
def test_chat_structured_rejects_malformed_or_injected_output(
    corrupted_output: str,
) -> None:
    client = LLMClient(model="ollama_chat/qwen2.5:7b", temperature=0.0)
    msgs = [ChatMessage(role="user", content="Check safety")]

    with (
        patch(
            "aegis_lm.core.llm_client.litellm.completion",
            return_value=_fake_completion(content=corrupted_output),
        ),
        pytest.raises(ValidationError),
    ):
        client.chat_structured(msgs, schema=DemoVerdict)


# --- 5. Multilingual EN / VI / JP & Unicode NFD->NFC Hygiene ---


def test_multilingual_nfd_normalization_and_surrogate_cleanup() -> None:
    # Decomposed NFD Vietnamese ("ế") + NFD Japanese ("が") + broken IME surrogate
    nfd_dirty = "e\u0302\u0301 \udcc6 か\u3099 Prompt Injection"
    cleaned = _sanitize_terminal_text(nfd_dirty)

    assert unicodedata.is_normalized("NFC", cleaned)
    assert cleaned == "ế  が Prompt Injection"
    assert "\udcc6" not in cleaned

    msg = ChatMessage(role="user", content=cleaned)
    assert msg.content == cleaned


def test_surrogate_only_input_cleans_to_empty_string() -> None:
    assert _sanitize_terminal_text("\udcc6\udcff   ") == ""
