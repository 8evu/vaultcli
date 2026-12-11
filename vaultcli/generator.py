"""Password generation (uses the `secrets` module, i.e. the OS CSPRNG)."""

from __future__ import annotations

import math
import secrets
import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"
AMBIGUOUS = set("Il1O0o")

MIN_LENGTH = 8
MAX_LENGTH = 256
MIN_MASTER_LENGTH = 10


def _pools(lower: bool, upper: bool, digits: bool, symbols: bool, avoid_ambiguous: bool):
    pools = []
    for enabled, chars in ((lower, LOWER), (upper, UPPER), (digits, DIGITS), (symbols, SYMBOLS)):
        if enabled:
            usable = "".join(c for c in chars if not (avoid_ambiguous and c in AMBIGUOUS))
            pools.append(usable)
    return pools


def generate(length: int = 20, *, lower: bool = True, upper: bool = True, digits: bool = True,
             symbols: bool = True, avoid_ambiguous: bool = False) -> str:
    """Return a random password containing at least one character of every enabled class."""
    if not MIN_LENGTH <= length <= MAX_LENGTH:
        raise ValueError(f"length must be between {MIN_LENGTH} and {MAX_LENGTH}")
    pools = _pools(lower, upper, digits, symbols, avoid_ambiguous)
    if not pools:
        raise ValueError("enable at least one character class")
    everything = "".join(pools)
    chars = [secrets.choice(pool) for pool in pools]  # one guaranteed from each class
    chars += [secrets.choice(everything) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def pool_size(*, lower: bool = True, upper: bool = True, digits: bool = True, symbols: bool = True,
              avoid_ambiguous: bool = False) -> int:
    """Number of distinct characters the generator can draw from with these options."""
    return len("".join(_pools(lower, upper, digits, symbols, avoid_ambiguous)))


def entropy_bits(length: int, pool_size: int) -> float:
    """Entropy of a uniformly random password. An upper bound for human-chosen ones."""
    return length * math.log2(pool_size) if pool_size > 1 else 0.0


def strength_label(bits: float) -> str:
    if bits < 40:
        return "weak"
    if bits < 60:
        return "fair"
    if bits < 80:
        return "strong"
    return "very strong"


def master_password_problems(password: str) -> list:
    """Reasons a master password should be rejected (empty list means acceptable)."""
    problems = []
    if len(password) < MIN_MASTER_LENGTH:
        problems.append(f"use at least {MIN_MASTER_LENGTH} characters (a few random words work well)")
    if len(set(password)) < 5:
        problems.append("use more different characters")
    return problems
