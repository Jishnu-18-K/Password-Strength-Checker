"""Estimate resistance against brute-force and dictionary attacks."""

import math
from typing import Dict

# Approximate guesses per second for different attack scenarios
ATTACK_RATES = {
    "online_throttled": 100,
    "online_unthrottled": 1_000,
    "offline_fast_hash": 1_000_000_000,
    "offline_slow_hash": 10_000,
    "offline_bcrypt": 10_000,
}


def _format_duration(seconds: float) -> str:
    """Convert seconds to a human-readable duration string."""
    if seconds < 1:
        return "Instant"
    if seconds < 60:
        return f"{seconds:.1f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.1f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 31536000:
        return f"{seconds / 86400:.1f} days"
    if seconds < 31536000 * 1000:
        return f"{seconds / 31536000:.1f} years"
    if seconds < 31536000 * 1_000_000:
        return f"{seconds / 31536000 / 1000:.1f} thousand years"
    if seconds < 31536000 * 1_000_000_000:
        return f"{seconds / 31536000 / 1_000_000:.1f} million years"
    return f"{seconds / 31536000 / 1_000_000_000:.1f} billion years"


def estimate_brute_force_time(password: str, charset_size: int) -> Dict[str, str]:
    """
    Estimate time to crack via brute force for various attack scenarios.
    Assumes attacker knows the charset but not the password.
    """
    if not password:
        return {k: "N/A" for k in ATTACK_RATES}

    combinations = charset_size ** len(password)
    results = {}
    for scenario, rate in ATTACK_RATES.items():
        avg_guesses = combinations / 2
        seconds = avg_guesses / rate
        results[scenario] = _format_duration(seconds)
    return results


def estimate_dictionary_attack(is_common: bool, entropy: float) -> str:
    """Estimate dictionary attack vulnerability."""
    if is_common:
        return "Very vulnerable - likely cracked in seconds to minutes"
    if entropy < 28:
        return "Vulnerable - may be cracked in hours with a large wordlist"
    if entropy < 40:
        return "Moderate - targeted dictionary attacks may succeed"
    if entropy < 60:
        return "Resistant - unlikely to be cracked via dictionary alone"
    return "Highly resistant - dictionary attacks are impractical"
