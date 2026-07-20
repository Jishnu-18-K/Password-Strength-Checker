"""Pattern detection for password security analysis."""

import re
from typing import List

SEQUENTIAL_PATTERNS = [
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
    "0123456789",
    "9876543210",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "!@#$%^&*()",
]

KEYBOARD_PATTERNS = [
    "qwerty", "asdfgh", "zxcvbn", "qazwsx", "1qaz2wsx",
    "password", "admin", "login", "welcome", "letmein",
]


def has_repeated_characters(password: str, threshold: int = 3) -> bool:
    """Return True if the same character repeats consecutively >= threshold times."""
    if len(password) < threshold:
        return False
    for i in range(len(password) - threshold + 1):
        if len(set(password[i : i + threshold])) == 1:
            return True
    return False


def has_sequential_characters(password: str, min_length: int = 3) -> bool:
    """Detect ascending/descending sequences in password."""
    lower = password.lower()
    for seq in SEQUENTIAL_PATTERNS:
        for i in range(len(seq) - min_length + 1):
            chunk = seq[i : i + min_length]
            if chunk in lower:
                return True
    return False


def has_keyboard_pattern(password: str) -> bool:
    """Detect common keyboard or word patterns."""
    lower = password.lower()
    return any(pattern in lower for pattern in KEYBOARD_PATTERNS)


def has_repeated_substring(password: str, min_len: int = 2) -> bool:
    """Detect repeated substrings (e.g., 'abcabc')."""
    for size in range(min_len, len(password) // 2 + 1):
        for i in range(len(password) - size * 2 + 1):
            chunk = password[i : i + size]
            if password[i + size : i + size * 2] == chunk:
                return True
    return False


def detect_patterns(password: str) -> List[str]:
    """Return a list of detected pattern issues."""
    issues: List[str] = []
    if has_repeated_characters(password):
        issues.append("Contains repeated characters (e.g., 'aaa')")
    if has_sequential_characters(password):
        issues.append("Contains sequential characters (e.g., '123', 'abc')")
    if has_keyboard_pattern(password):
        issues.append("Contains common keyboard or word patterns")
    if has_repeated_substring(password):
        issues.append("Contains repeated substrings")
    if re.search(r"(.)\1{2,}", password):
        issues.append("Contains 3+ identical consecutive characters")
    return issues
