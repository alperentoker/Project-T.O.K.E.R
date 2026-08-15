"""
Shannon Entropy computation for detecting high-randomness secret strings.
"""

import math
from typing import Dict, Set

# Common code keywords, method chains, and DOM APIs that should NEVER be flagged as secrets
CODE_KEYWORDS: Set[str] = {
    "document",
    "getelementbyid",
    "getelementsbyclassname",
    "queryselector",
    "queryselectorall",
    "addeventlistener",
    "tolowercase",
    "touppercase",
    "localstorage",
    "sessionstorage",
    "console",
    "window",
    "location",
    "stringify",
    "encodeuricomponent",
    "decodeuricomponent",
    "innerhtml",
    "textcontent",
    "preventdefault",
    "stoppropagation",
    "currenttarget",
    "target",
    "value",
    "slice",
    "replace",
    "substring",
    "split",
    "concat",
    "includes",
    "indexof",
}


def calculate_shannon_entropy(data: str) -> float:
    """
    Calculate Shannon Entropy of a string.
    Higher values (e.g. > 4.8) indicate high randomness typical of API keys and tokens.
    """
    if not data:
        return 0.0

    length = len(data)
    frequency: Dict[str, int] = {}
    for char in data:
        frequency[char] = frequency.get(char, 0) + 1

    entropy = 0.0
    for count in frequency.values():
        p = count / length
        entropy -= p * math.log2(p)

    return round(entropy, 3)


def is_high_entropy_token(candidate: str, threshold: float = 4.8, min_len: int = 16) -> bool:
    """
    Determine if a candidate string looks like a high-entropy secret token.
    Filters out code logic, DOM calls, method chains, and URLs.
    """
    candidate = candidate.strip("\"'` ")
    if len(candidate) < min_len:
        return False

    lowered = candidate.lower()

    # Ignore strings with spaces or code structural symbols
    if any(c in candidate for c in (" ", "\t", "\n", "<", ">", "{", "}", ";", "[", "]", "=", "(", ")", "+", "!", "?")):
        return False

    # Ignore method chains (e.g. foo.bar.baz or document.getElementById)
    if candidate.count(".") >= 2:
        return False

    # Ignore common code keywords
    if any(kw in lowered for kw in CODE_KEYWORDS):
        return False

    score = calculate_shannon_entropy(candidate)
    return score >= threshold
