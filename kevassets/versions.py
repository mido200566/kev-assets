"""Plain dotted-number version comparison. Anything else is 'cannot tell'."""
import re


def parse(text):
    """'2.14.1' -> [2, 14, 1]. Returns None for letters, builds, empty text."""
    if not text or not re.fullmatch(r"[0-9]+(\.[0-9]+)*", text):
        return None
    return [int(part) for part in text.split(".")]


def compare(a, b):
    """-1, 0 or 1. The shorter list is padded with zeros, so 2.0 equals 2.0.0."""
    length = max(len(a), len(b))
    a = a + [0] * (length - len(a))
    b = b + [0] * (length - len(b))
    return (a > b) - (a < b)
