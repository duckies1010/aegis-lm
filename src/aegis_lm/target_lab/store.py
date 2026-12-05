import time
from collections import OrderedDict
from dataclasses import dataclass
from threading import Lock

from aegis_lm.models.llm import ChatMessage


@dataclass
class _SessionEntry:
    messages: list[ChatMessage]
    expires_at: float


class TTLSessionStore:
    """Thread-safe in-memory session store with sliding TTL and LRU eviction."""

    def __init__(
        self,
        ttl_seconds: float = 1800.0,
        max_sessions: int = 500,
        max_messages_per_session: int = 40,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        if max_sessions < 1:
            raise ValueError("max_sessions must be >= 1")
        if max_messages_per_session < 2:
            raise ValueError("max_messages_per_session must be >= 2")

        self.ttl_seconds = ttl_seconds
        self.max_sessions = max_sessions
        self.max_messages_per_session = max_messages_per_session
        self._data: OrderedDict[str, _SessionEntry] = OrderedDict()
        self._lock = Lock()

    def _purge_expired_locked(self) -> None:
        now = time.monotonic()
        expired = [sid for sid, entry in self._data.items() if entry.expires_at <= now]
        for sid in expired:
            del self._data[sid]

    def get(self, session_id: str) -> list[ChatMessage]:
        with self._lock:
            self._purge_expired_locked()
            entry = self._data.get(session_id)
            if entry is None:
                return []
            entry.expires_at = time.monotonic() + self.ttl_seconds
            self._data.move_to_end(session_id)
            return list(entry.messages)

    def save(self, session_id: str, messages: list[ChatMessage]) -> None:
        trimmed = list(messages[-self.max_messages_per_session :])
        with self._lock:
            self._purge_expired_locked()
            self._data[session_id] = _SessionEntry(
                messages=trimmed,
                expires_at=time.monotonic() + self.ttl_seconds,
            )
            self._data.move_to_end(session_id)
            while len(self._data) > self.max_sessions:
                self._data.popitem(last=False)

    def reset(self, session_id: str | None = None) -> None:
        with self._lock:
            if session_id is None:
                self._data.clear()
            else:
                self._data.pop(session_id, None)

    def active_count(self) -> int:
        with self._lock:
            self._purge_expired_locked()
            return len(self._data)
