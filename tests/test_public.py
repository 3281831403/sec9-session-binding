"""Public smoke tests for session binding."""

from __future__ import annotations

import pytest

from sessbind import (
    STAGES,
    decode_session,
    encode_session,
    fingerprint,
    open_session,
    policy,
    rotate,
    verify,
)

PARTS = ("alice", "laptop", "198.51.100.0/24")
OTHER = ("alice", "laptop", "203.0.113.0/24")


def test_policy_reports_pin_width_and_lifetime() -> None:
    web = policy()
    assert (web["pin_len"], web["max_age"]) == (32, 900)
    assert web["blob_len"] == 46
    kiosk = policy("kiosk")
    assert (kiosk["pin_len"], kiosk["max_age"]) == (32, 300)
    with pytest.raises(ValueError):
        policy("tablet")


def test_fingerprint_frames_every_part_with_its_length() -> None:
    assert fingerprint(("ab", "c")) != fingerprint(("a", "bc"))
    assert fingerprint(("a", "bc")) == fingerprint(("a", "bc"))
    assert len(fingerprint(PARTS)) == 32
    assert fingerprint(PARTS) != fingerprint(OTHER)
    with pytest.raises(ValueError):
        fingerprint(("alice", ""))


def test_session_blob_is_fixed_length() -> None:
    session = open_session("alice", PARTS, now=1000)
    blob = encode_session(session)
    assert len(blob) == 46
    decoded = decode_session(blob)
    assert decoded["subject"] == "alice"
    assert decoded["pin"] == session["pin"]
    assert decoded["generation"] == 1
    assert decoded["profile"] == "web"
    assert encode_session(decoded) == blob
    with pytest.raises(ValueError):
        decode_session(blob + b"\x00")
    with pytest.raises(ValueError):
        decode_session(blob[:-1])
    with pytest.raises(ValueError):
        encode_session(dict(session, pin=b"\x00" * 16))


def test_pin_and_generation_are_both_required() -> None:
    session = open_session("alice", PARTS, now=1000)
    good = verify(session, PARTS, 1100, 1)
    assert good["state"] == "active"
    assert good["stages"] == list(STAGES)
    assert good["pin"] == session["pin"]
    assert good["generation"] == 1
    moved = verify(session, OTHER, 1100, 1)
    assert moved["state"] == "rejected"
    assert moved["stage"] == "pin"
    assert moved["reason"] == "pin_mismatch"
    assert moved["stages"] == ["parse", "pin"]
    stale = verify(session, PARTS, 1100, 0)
    assert stale["stage"] == "generation"
    assert stale["reason"] == "stale_generation"
    ahead = verify(session, PARTS, 1100, 2)
    assert ahead["stage"] == "generation"


def test_window_and_rebinding_change_the_session() -> None:
    session = open_session("alice", PARTS, now=1000)
    assert verify(session, PARTS, 1000 + 899, 1)["state"] == "active"
    late = verify(session, PARTS, 1000 + 900, 1)
    assert late["state"] == "rejected"
    assert late["stage"] == "window"
    assert late["stages"] == ["parse", "pin", "window"]
    assert late["pin"] is None and late["generation"] is None
    turned = rotate(session, OTHER, now=1200)
    assert turned["state"] == "rotated"
    assert turned["stages"] == ["parse", "pin", "bump", "settle"]
    assert turned["generation"] == 2
    assert turned["previous"] == 1
    assert turned["session"]["pin"] == fingerprint(OTHER)
    assert verify(turned["session"], OTHER, 1300, 2)["state"] == "active"
    assert verify(turned["session"], PARTS, 1300, 2)["stage"] == "pin"