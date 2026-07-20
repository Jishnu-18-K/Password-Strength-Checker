"""Password entropy calculation."""

import math
from collections import Counter


def charset_size(password: str) -> int:
    """Estimate the character pool size used in the password."""
    size = 0
    if any(c.islower() for c in password):
        size += 26
    if any(c.isupper() for c in password):
        size += 26
    if any(c.isdigit() for c in password):
        size += 10
    if any(not c.isalnum() for c in password):
        size += 32
    return max(size, 1)


def calculate_entropy(password: str) -> float:
    """
    Calculate Shannon entropy in bits.
    Uses both charset-based and frequency-based estimates, returning the higher value.
    """
    if not password:
        return 0.0

    pool = charset_size(password)
    charset_entropy = len(password) * math.log2(pool)

    counts = Counter(password)
    length = len(password)
    shannon = -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )
    frequency_entropy = shannon * length

    return round(max(charset_entropy, frequency_entropy), 2)
