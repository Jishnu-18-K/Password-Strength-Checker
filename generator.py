"""Secure password generator."""

import random
import string
from typing import Optional


DEFAULT_CHARSETS = {
    "lowercase": string.ascii_lowercase,
    "uppercase": string.ascii_uppercase,
    "digits": string.digits,
    "special": "!@#$%^&*()-_=+[]{}|;:,.<>?",
}


def generate_password(
    length: int = 16,
    use_uppercase: bool = True,
    use_lowercase: bool = True,
    use_digits: bool = True,
    use_special: bool = True,
    exclude_ambiguous: bool = False,
) -> str:
    """
    Generate a cryptographically random password meeting specified criteria.
    Ensures at least one character from each selected charset.
    """
    if length < 4:
        raise ValueError("Password length must be at least 4")

    charsets = []
    if use_lowercase:
        chars = DEFAULT_CHARSETS["lowercase"]
        if exclude_ambiguous:
            chars = chars.replace("l", "")
        charsets.append(chars)
    if use_uppercase:
        chars = DEFAULT_CHARSETS["uppercase"]
        if exclude_ambiguous:
            chars = chars.replace("O", "").replace("I", "")
        charsets.append(chars)
    if use_digits:
        chars = DEFAULT_CHARSETS["digits"]
        if exclude_ambiguous:
            chars = chars.replace("0", "").replace("1", "")
        charsets.append(chars)
    if use_special:
        charsets.append(DEFAULT_CHARSETS["special"])

    if not charsets:
        raise ValueError("At least one character set must be selected")

    rng = random.SystemRandom()
    password_chars = [rng.choice(cs) for cs in charsets]

    all_chars = "".join(charsets)
    remaining = length - len(password_chars)
    password_chars.extend(rng.choice(all_chars) for _ in range(remaining))
    rng.shuffle(password_chars)

    return "".join(password_chars)


def generate_passphrase(
    word_count: int = 4,
    separator: str = "-",
    capitalize: bool = True,
    add_number: bool = True,
    add_special: bool = True,
    word_list: Optional[list] = None,
) -> str:
    """Generate a memorable passphrase from random words."""
    default_words = [
        "apple", "river", "cloud", "tiger", "maple", "stone", "ocean", "eagle",
        "forest", "candle", "bridge", "planet", "silver", "thunder", "crystal",
        "falcon", "garden", "harbor", "island", "jungle", "knight", "lunar",
        "meadow", "nebula", "oracle", "phoenix", "quartz", "rocket", "sunset",
        "temple", "unicorn", "violet", "wizard", "zenith", "anchor", "breeze",
    ]
    words = word_list or default_words
    rng = random.SystemRandom()
    selected = [rng.choice(words) for _ in range(word_count)]

    if capitalize:
        selected = [w.capitalize() for w in selected]

    phrase = separator.join(selected)

    if add_number:
        phrase += str(rng.randint(10, 99))
    if add_special:
        phrase += rng.choice("!@#$%")

    return phrase
