"""
Safe token verifier and JWT metadata decoder for Project T.O.K.E.R.
"""

import base64
import json
from typing import Tuple, Optional
from toker.core.models import VerificationStatus


def verify_and_inspect_secret(rule_id: str, raw_secret: str) -> Tuple[VerificationStatus, Optional[str]]:
    """
    Safely inspects a secret without compromising security or performing destructive calls.
    Returns (VerificationStatus, optional notes).
    """
    if rule_id == "JWT_TOKEN":
        return inspect_jwt_token(raw_secret)
    
    # Generic status for other patterns unless active check is triggered
    return (VerificationStatus.UNVERIFIED, "Pattern matched. Manual rotation recommended.")


def inspect_jwt_token(jwt_str: str) -> Tuple[VerificationStatus, Optional[str]]:
    """
    Decodes JWT payload without signature verification to inspect issuer, subject, and expiration.
    """
    try:
        parts = jwt_str.split(".")
        if len(parts) != 3:
            return (VerificationStatus.INVALID, "Malformed JWT structure.")

        payload_b64 = parts[1]
        # Pad base64 string
        padded_b64 = payload_b64 + "=" * (-len(payload_b64) % 4)
        decoded_bytes = base64.urlsafe_b64decode(padded_b64)
        payload_data = json.loads(decoded_bytes.decode("utf-8"))

        notes = []
        if "iss" in payload_data:
            notes.append(f"Issuer: {payload_data['iss']}")
        if "sub" in payload_data:
            notes.append(f"Subject: {payload_data['sub']}")
        if "role" in payload_data:
            notes.append(f"Role: {payload_data['role']}")
        if "exp" in payload_data:
            notes.append(f"Exp Timestamp: {payload_data['exp']}")

        note_str = " | ".join(notes) if notes else "JWT payload decoded successfully."
        return (VerificationStatus.DECODED_JWT, note_str)

    except Exception as e:
        return (VerificationStatus.ERROR, f"Failed to decode JWT payload: {str(e)}")
