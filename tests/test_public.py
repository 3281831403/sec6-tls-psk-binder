"""Public contract tests for TLS 1.3 PSK binder handling."""

from __future__ import annotations

import pytest

from pskbinder import compute_binder, verify_binder, verify_binders

PSK = b"\x01" * 32
TRANSCRIPT = b"\x16\x03\x01" + b"\x00" * 40
BINDER = bytes.fromhex(
    "b75145d74941781b5fd71768829c69e6c88025374b6bf3294a55fe7d14cf987b"
)


def test_public_binder_known_answer() -> None:
    assert compute_binder(PSK, TRANSCRIPT) == BINDER
    assert verify_binder(PSK, TRANSCRIPT, BINDER) is True


def test_public_external_and_resumption_differ() -> None:
    external = compute_binder(PSK, TRANSCRIPT, True)
    resumption = compute_binder(PSK, TRANSCRIPT, False)
    assert external != resumption
    assert verify_binder(PSK, TRANSCRIPT, resumption) is True
    assert verify_binder(PSK, TRANSCRIPT, external, True) is True


def test_public_short_binder_is_rejected() -> None:
    binder = compute_binder(PSK, TRANSCRIPT)
    assert verify_binder(PSK, TRANSCRIPT, binder) is True
    assert verify_binder(PSK, TRANSCRIPT, binder[:16]) is False
    assert verify_binder(PSK, TRANSCRIPT, binder + b"\x00") is False


def test_public_binder_count_must_match_identities() -> None:
    binder = compute_binder(PSK, TRANSCRIPT)
    offers = [{"identity": b"ticket-a", "ticket_age_ms": 0}]
    assert verify_binders(PSK, TRANSCRIPT, offers, [binder]) is True
    assert verify_binders(PSK, TRANSCRIPT, offers, [binder, binder]) is False


def test_public_ticket_age_range_is_enforced() -> None:
    binder = compute_binder(PSK, TRANSCRIPT)
    too_old = [{"identity": b"ticket-a", "ticket_age_ms": 2 ** 32}]
    negative = [{"identity": b"ticket-a", "ticket_age_ms": -1}]
    assert verify_binders(PSK, TRANSCRIPT, too_old, [binder]) is False
    assert verify_binders(PSK, TRANSCRIPT, negative, [binder]) is False