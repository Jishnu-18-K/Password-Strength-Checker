"""Password analysis history storage and comparison."""

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import List, Optional


HISTORY_FILE = Path(__file__).resolve().parent.parent / "data" / "history.json"
MAX_HISTORY = 50


@dataclass
class HistoryEntry:
    """Stored password analysis record (password itself is never stored)."""

    timestamp: str
    password_hash: str
    score: int
    rating: str
    entropy: float
    length: int


class PasswordHistory:
    """Manages password analysis history using hashed identifiers."""

    def __init__(self, history_path: Optional[Path] = None):
        self._path = history_path or HISTORY_FILE
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._entries: List[HistoryEntry] = self._load()

    @staticmethod
    def _hash_password(password: str) -> str:
        return hashlib.sha256(password.encode("utf-8")).hexdigest()[:16]

    def _load(self) -> List[HistoryEntry]:
        if not self._path.exists():
            return []
        try:
            with open(self._path, encoding="utf-8") as f:
                data = json.load(f)
            return [HistoryEntry(**entry) for entry in data]
        except (json.JSONDecodeError, TypeError):
            return []

    def _save(self) -> None:
        with open(self._path, "w", encoding="utf-8") as f:
            json.dump([asdict(e) for e in self._entries], f, indent=2)

    def add(self, password: str, score: int, rating: str, entropy: float) -> None:
        """Record an analysis result without storing the plaintext password."""
        entry = HistoryEntry(
            timestamp=datetime.now().isoformat(timespec="seconds"),
            password_hash=self._hash_password(password),
            score=score,
            rating=rating,
            entropy=entropy,
            length=len(password),
        )
        self._entries.insert(0, entry)
        self._entries = self._entries[:MAX_HISTORY]
        self._save()

    def get_all(self) -> List[HistoryEntry]:
        return list(self._entries)

    def was_analyzed_before(self, password: str) -> bool:
        """Check if this password was previously analyzed."""
        pwd_hash = self._hash_password(password)
        return any(e.password_hash == pwd_hash for e in self._entries)

    def clear(self) -> None:
        self._entries = []
        self._save()

    def compare_with_previous(self, password: str, score: int) -> Optional[str]:
        """Compare current score with the last analysis of the same password."""
        pwd_hash = self._hash_password(password)
        for entry in self._entries:
            if entry.password_hash == pwd_hash:
                diff = score - entry.score
                if diff > 0:
                    return f"Improved by {diff} points since last check"
                if diff < 0:
                    return f"Decreased by {abs(diff)} points since last check"
                return "Same score as last check"
        return None
