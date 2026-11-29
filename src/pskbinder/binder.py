"""TLS 1.3 external/resumption PSK binder computation and checking.

The binder is ``HMAC(finished_key, Transcript-Hash(Truncate(ClientHello)))``
with ``finished_key`` expanded from the binder key, and the binder key derived
from the early secret through the TLS 1.3 labelled HKDF (RFC 8446, section 7.1).
"""

from __future__ import annotations

import hashlib
import hmac

_HASH_LEN = 32
_ERROR = "invalid psk binder"
_MAX_AGE = 2 ** 32 - 1
_LABEL_PREFIX = b"tls13 "
_EMPTY_HASH = hashlib.sha256(b"").digest()


def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def _as_bytes(value):
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    raise ValueError(_ERROR)


def hkdf_extract(salt, ikm):
    """HKDF-Extract: HMAC(salt, IKM)."""
    return _hmac(salt, ikm)


def hkdf_expand(secret, info, length):
    """HKDF-Expand with SHA-256 output blocks."""
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise ValueError(_ERROR)
    if length > 255 * _HASH_LEN:
        raise ValueError(_ERROR)
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = _hmac(secret, block + info + bytes([counter]))
        out += block
        counter += 1
    return out[:length]


def expand_label(secret, label, context, length):
    """HKDF-Expand-Label with the TLS 1.3 ``tls13 `` prefix and framing.

    The info structure is::

        uint16 length;                       // output length, big endian
        opaque label<7..255>;                // "tls13 " + name, 1-byte length
        opaque context<0..255>;              // 1-byte length

    ``label`` is the bare caller-supplied name; the prefix is added here.
    """
    if not isinstance(label, (bytes, bytearray)) or not isinstance(
        context, (bytes, bytearray)
    ):
        raise ValueError(_ERROR)
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise ValueError(_ERROR)
    if length > 0xFFFF:
        raise ValueError(_ERROR)
    full_label = _LABEL_PREFIX + bytes(label)
    if not 1 <= len(full_label) <= 255:
        raise ValueError(_ERROR)
    ctx = bytes(context)
    if len(ctx) > 255:
        raise ValueError(_ERROR)
    info = (
        length.to_bytes(2, "big")
        + len(full_label).to_bytes(1, "big")
        + full_label
        + len(ctx).to_bytes(1, "big")
        + ctx
    )
    return hkdf_expand(secret, info, length)


def early_secret(psk):
    """HKDF-Extract with a 32-byte all-zero salt over the supplied PSK."""
    key = _as_bytes(psk)
    if not key:
        raise ValueError(_ERROR)
    return hkdf_extract(b"\x00" * _HASH_LEN, key)


def binder_key(psk, external=False):
    """Derive the external ("ext binder") or resumption ("res binder") key."""
    label = b"ext binder" if external else b"res binder"
    return expand_label(early_secret(psk), label, _EMPTY_HASH, _HASH_LEN)


def finished_key(bkey):
    """Expand the finished key with the "finished" label and empty context."""
    return expand_label(_as_bytes(bkey), b"finished", b"", _HASH_LEN)


def compute_binder(psk, truncated_transcript, external=False):
    """Compute the full 32-byte binder for a truncated ClientHello transcript."""
    if not isinstance(truncated_transcript, (bytes, bytearray)):
        raise ValueError(_ERROR)
    transcript = bytes(truncated_transcript)
    if not transcript:
        raise ValueError(_ERROR)
    transcript_hash = hashlib.sha256(transcript).digest()
    key = finished_key(binder_key(psk, external))
    return _hmac(key, transcript_hash)


def verify_binder(psk, truncated_transcript, binder, external=False):
    """Return True only for a full-length binder matching the transcript.

    Any structural problem (wrong length, wrong content, empty prefix, bad
    key) yields False; no exception escapes this entry point.
    """
    if not isinstance(binder, (bytes, bytearray)):
        return False
    raw = bytes(binder)
    if len(raw) != _HASH_LEN:
        return False
    try:
        expected = compute_binder(psk, truncated_transcript, external)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(expected, raw)


def _age_ok(value):
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _MAX_AGE


def verify_binders(psk, truncated_transcript, identities, binders, external=False):
    """Check one binder per identity offer; any structural problem is False."""
    if not isinstance(identities, (list, tuple)) or not isinstance(
        binders, (list, tuple)
    ):
        return False
    if not identities or not binders:
        return False
    if len(identities) != len(binders):
        return False
    for offer, binder in zip(identities, binders):
        if not isinstance(offer, dict):
            return False
        identity = offer.get("identity")
        age = offer.get("ticket_age_ms")
        if not isinstance(identity, (bytes, bytearray)) or not identity:
            return False
        if not _age_ok(age):
            return False
        if not verify_binder(psk, truncated_transcript, binder, external):
            return False
    return True
