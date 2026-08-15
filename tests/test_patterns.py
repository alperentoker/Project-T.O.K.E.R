import pytest
from toker.core.patterns import SECRET_PATTERNS, mask_secret


def test_secret_pattern_matching():
    # Test OpenAI Key regex
    openai_pattern = next(p for p in SECRET_PATTERNS if p.rule_id == "OPENAI_API_KEY")
    match = openai_pattern.regex.findall("sk-proj-1234567890abcdefghijklmnopqrstuvwxyz123456")
    assert len(match) == 1

    # Test AWS Key regex
    aws_pattern = next(p for p in SECRET_PATTERNS if p.rule_id == "AWS_ACCESS_KEY")
    match_aws = aws_pattern.regex.findall("AKIAIOSFODNN7EXAMPLE")
    assert len(match_aws) == 1
    assert match_aws[0] == "AKIAIOSFODNN7EXAMPLE"


def test_mask_secret():
    masked_short = mask_secret("sk-1234")
    assert "*" in masked_short

    masked_long = mask_secret("sk-proj-1234567890abcdefghijklmnopqrstuvwxyz")
    assert masked_long.startswith("sk-pro...")
    assert masked_long.endswith("wxyz")
