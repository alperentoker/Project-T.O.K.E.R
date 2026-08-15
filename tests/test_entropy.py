import pytest
from toker.core.entropy import calculate_shannon_entropy, is_high_entropy_token


def test_calculate_shannon_entropy():
    # Low entropy (repetitive)
    low_entropy = calculate_shannon_entropy("aaaaaaaaaaaaaaaa")
    assert low_entropy == 0.0

    # High entropy (random API key candidate)
    high_entropy = calculate_shannon_entropy("xK9#mQ2$pL7@vW4!")
    assert high_entropy > 3.5


def test_is_high_entropy_token():
    assert is_high_entropy_token("a9F3k1P9zL2mX8qV7wR0tY4uI6oO1pA", threshold=4.0) is True
    assert is_high_entropy_token("hello_world_test_string", threshold=4.5) is False
    assert is_high_entropy_token("short", threshold=4.5, min_len=10) is False
