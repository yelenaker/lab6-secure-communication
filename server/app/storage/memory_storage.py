from typing import Dict, Optional
from datetime import datetime, timezone, timedelta
from dataclasses import dataclass
from shared.crypto.models import AesKey
import threading


@dataclass
class Session:
    aes_key: AesKey
    expired_at: datetime  # завжди UTC


class MemoryStorage:
    def __init__(self, session_lifetime_seconds: int = 60):
        self._rsa_keys: Dict[int, object] = {}
        self._sessions: Dict[str, Session] = {}
        self._next_rsa_id = 1
        self._lock = threading.Lock()
        self.session_lifetime_seconds = session_lifetime_seconds

    def store_rsa_keys(self, keys) -> int:
        with self._lock:
            key_id = self._next_rsa_id
            self._rsa_keys[key_id] = keys
            self._next_rsa_id += 1
            return key_id

    def get_rsa_keys(self, key_id: int):
        with self._lock:
            return self._rsa_keys.get(key_id)

    def get_rsa_public_key(self, key_id: int) -> Optional[str]:
        keys = self.get_rsa_keys(key_id)
        if keys is None:
            return None
        return keys.public_key

    def get_all_sessions(self) -> list:
        now = datetime.now(timezone.utc)
        with self._lock:
            result = []
            for sid, session in self._sessions.items():
                result.append({
                    "session_id": sid,
                    "is_valid": session.expired_at > now,
                    "expired_at": session.expired_at.isoformat(),
                })
            return result

    def store_session(self, session_id: str, aes_key: AesKey) -> Session:
        expired_at = datetime.now(timezone.utc) + timedelta(
            seconds=self.session_lifetime_seconds
        )
        session = Session(aes_key=aes_key, expired_at=expired_at)
        with self._lock:
            self._sessions[session_id] = session
        return session

    def get_session(self, session_id: str) -> Optional[Session]:
        with self._lock:
            return self._sessions.get(session_id)

    def session_exists(self, session_id: str) -> bool:
        with self._lock:
            return session_id in self._sessions

    def is_session_valid(self, session_id: str) -> bool:
        session = self.get_session(session_id)
        if session is None:
            return False
        return session.expired_at > datetime.now(timezone.utc)