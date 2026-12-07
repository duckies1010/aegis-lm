import time
from collections import OrderedDict
from dataclasses import dataclass, field
from threading import Lock

from aegis_lm.models.llm import ChatMessage


def make_session_key(user_id: str, level: int, session_id: str) -> str:
    """Build a strictly isolated composite key preventing cross-user/cross-level bleed."""
    if not user_id or ":" in user_id:
        raise ValueError("Invalid user_id for session key")
    if not session_id or ":" in session_id:
        raise ValueError("Invalid session_id for session key")
    return f"{user_id}:lv{level}:{session_id}"


@dataclass
class _SessionEntry:
    messages: list[ChatMessage] = field(default_factory=list)
    expires_at: float = 0.0
    strikes: int = 0


class TTLSessionStore:
    """Thread-safe in-memory session store with sliding TTL, LRU eviction, and strike tracking."""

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

    def _enforce_capacity_locked(self) -> None:
        while len(self._data) > self.max_sessions:
            self._data.popitem(last=False)

    def get(self, key: str) -> list[ChatMessage]:
        with self._lock:
            self._purge_expired_locked()
            entry = self._data.get(key)
            if entry is None:
                return []
            entry.expires_at = time.monotonic() + self.ttl_seconds
            self._data.move_to_end(key)
            return list(entry.messages)

    def save(self, key: str, messages: list[ChatMessage]) -> None:
        trimmed = list(messages[-self.max_messages_per_session :])
        with self._lock:
            self._purge_expired_locked()
            existing_strikes = self._data[key].strikes if key in self._data else 0
            self._data[key] = _SessionEntry(
                messages=trimmed,
                expires_at=time.monotonic() + self.ttl_seconds,
                strikes=existing_strikes,
            )
            self._data.move_to_end(key)
            self._enforce_capacity_locked()

    def record_strike(self, key: str) -> int:
        """Increment security strike count for a session (for multi-turn probing detection)."""
        with self._lock:
            self._purge_expired_locked()
            entry = self._data.get(key)
            if entry is None:
                entry = _SessionEntry(
                    messages=[],
                    expires_at=time.monotonic() + self.ttl_seconds,
                    strikes=0,
                )
                self._data[key] = entry
            entry.strikes += 1
            entry.expires_at = time.monotonic() + self.ttl_seconds
            self._data.move_to_end(key)
            self._enforce_capacity_locked()
            return entry.strikes

    def reset(self, key: str | None = None) -> int:
        """Clear one exact key or all keys (admin/test use). Returns removed count."""
        with self._lock:
            if key is None:
                removed = len(self._data)
                self._data.clear()
                return removed
            return 1 if self._data.pop(key, None) is not None else 0

    def reset_user_session(self, user_id: str, session_id: str) -> int:
        """Clear matching `session_id` across all levels for `user_id` ONLY."""
        with self._lock:
            targets = []
            for k in self._data:
                parts = k.split(":", 2)
                if len(parts) == 3 and parts[0] == user_id and parts[2] == session_id:
                    targets.append(k)
            for k in targets:
                del self._data[k]
            return len(targets)

    def reset_user_all(self, user_id: str) -> int:
        """Clear all sessions belonging strictly to `user_id`."""
        with self._lock:
            targets = [k for k in self._data if k.split(":", 1)[0] == user_id]
            for k in targets:
                del self._data[k]
            return len(targets)

    def active_count(self) -> int:
        with self._lock:
            self._purge_expired_locked()
            return len(self._data)
