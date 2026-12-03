"""Session pinning: fingerprint derivation, generations and rebinding.

A session blob is laid out as

    subject (8 ascii) | pin (32) | generation (1) | issued (4, big endian) |
    profile code (1)

A fingerprint is a digest over the parts in order, and every part is written as
its length followed by its bytes, so that shifting a byte from one part to the
next changes the result.  A session carries the pin, the generation and the
second it was issued.  Verification walks parse, pin, window, generation and
settle; the generation must be equal to the stored one, never merely ordered.
Rebinding walks parse, pin, bump and settle and always installs a fresh pin.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid session object"

PROFILES = {
    "web": {"pin_len": 32, "max_age": 900},
    "kiosk": {"pin_len": 32, "max_age": 300},
}
DEFAULT_PROFILE = "web"
CODES = {"web": 1, "kiosk": 2}
NAMES = {1: "web", 2: "kiosk"}
STAGES = ("parse", "pin", "window", "generation", "settle")
ROTATE_STAGES = ("parse", "pin", "bump", "settle")
MAX_TIME = 0xFFFFFFFF
BLOB_LEN = 46


def _digest(label, data):
    return hashlib.sha256(label + b"|" + bytes(data)).digest()


def _profile(name):
    if name not in PROFILES:
        raise ValueError(ERROR)
    return PROFILES[name]


def _pad(text, width):
    if len(text) < 1 or len(text) > width or b"\x00" in text:
        raise ValueError(ERROR)
    return text.ljust(width, b"\x00")


def _unpad(field):
    text = field.rstrip(b"\x00")
    if not text:
        raise ValueError(ERROR)
    try:
        return text.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc


def _fail(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    return result


def policy(profile=DEFAULT_PROFILE):
    """Report the pin width and the lifetime of one profile."""
    entry = _profile(profile)
    return {
        "profile": profile,
        "pin_len": entry["pin_len"],
        "max_age": entry["max_age"],
        "blob_len": 8 + entry["pin_len"] + 1 + 4 + 1,
    }


def fingerprint(parts):
    """Digest the parts with a length in front of every one of them."""
    body = b""
    if not parts:
        raise ValueError(ERROR)
    for part in parts:
        raw = str(part).encode("utf-8")
        if not raw:
            raise ValueError(ERROR)
        body += len(raw).to_bytes(4, "big") + raw
    return _digest(b"sessbind-fingerprint", body)


def encode_session(session):
    """Write the fixed length session blob."""
    entry = _profile(str(session["profile"]))
    body = _pad(str(session["subject"]).encode("ascii"), 8)
    pin = bytes(session["pin"])
    if len(pin) != entry["pin_len"]:
        raise ValueError(ERROR)
    generation = int(session["generation"])
    if not 1 <= generation <= 255:
        raise ValueError(ERROR)
    issued = int(session["issued"])
    if not 0 <= issued <= MAX_TIME:
        raise ValueError(ERROR)
    return (
        body
        + pin
        + bytes([generation])
        + issued.to_bytes(4, "big")
        + bytes([CODES[str(session["profile"])]])
    )


def decode_session(blob):
    """Read the fixed length session blob, refusing trailing bytes."""
    data = bytes(blob)
    if len(data) != BLOB_LEN:
        raise ValueError(ERROR)
    profile = NAMES.get(data[-1])
    if profile is None:
        raise ValueError(ERROR)
    entry = PROFILES[profile]
    pin_len = entry["pin_len"]
    generation_at = 8 + pin_len
    issued_at = generation_at + 1
    profile_at = issued_at + 4
    if data[profile_at] != data[-1]:
        raise ValueError(ERROR)
    generation = data[generation_at]
    if not 1 <= generation <= 255:
        raise ValueError(ERROR)
    return {
        "subject": _unpad(data[0:8]),
        "pin": data[8 : 8 + pin_len],
        "generation": generation,
        "issued": int.from_bytes(data[issued_at:profile_at], "big"),
        "profile": profile,
    }


def open_session(subject, parts, profile=DEFAULT_PROFILE, now=0):
    """Start a session pinned to the parts of the current device."""
    _profile(profile)
    return {
        "subject": subject,
        "pin": fingerprint(parts),
        "generation": 1,
        "issued": int(now),
        "profile": profile,
    }


def rotate(session, parts, now):
    """Rebind the session to new parts and bump the generation."""
    _profile(str(session["profile"]))
    fresh = dict(session)
    fresh["pin"] = fingerprint(parts)
    fresh["generation"] = int(session["generation"]) + 1
    fresh["issued"] = int(now)
    return {
        "state": "rotated",
        "stage": "settle",
        "stages": list(ROTATE_STAGES),
        "session": fresh,
        "previous": int(session["generation"]),
        "generation": int(fresh["generation"]),
    }


def verify(session, parts, now, generation):
    """Check the pin, the age and the generation of a session."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "pin": None,
        "generation": None,
    }
    try:
        profile = str(session["profile"])
        issued = int(session["issued"])
        stored = int(session["generation"])
        stamp = int(now)
        seen = int(generation)
    except (KeyError, TypeError, ValueError):
        return _fail(result, "parse", "malformed_session")
    if profile not in PROFILES or not 0 <= issued <= MAX_TIME:
        return _fail(result, "parse", "malformed_session")
    if not 0 <= stamp <= MAX_TIME:
        return _fail(result, "parse", "malformed_session")
    entry = PROFILES[profile]
    pin = bytes(session["pin"])
    if len(pin) != entry["pin_len"]:
        return _fail(result, "parse", "malformed_session")
    if pin != fingerprint(parts):
        return _fail(result, "pin", "pin_mismatch")
    if stamp >= issued + entry["max_age"]:
        return _fail(result, "window", "expired")
    if seen != stored:
        return _fail(result, "generation", "stale_generation")
    result["state"] = "active"
    result["stage"] = "settle"
    result["stages"] = list(STAGES)
    result["pin"] = pin
    result["generation"] = seen
    return result