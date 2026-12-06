"""Small, well-structured utilities used as the reviewer's clean sample."""

import hashlib


def sha256_hex(text: str) -> str:
    """Return the SHA-256 hex digest of a text string."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def clamp(value: float, low: float, high: float) -> float:
    """Clamp value into the inclusive [low, high] range."""
    return max(low, min(high, value))
