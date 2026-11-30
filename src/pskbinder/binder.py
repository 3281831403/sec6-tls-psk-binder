"""TLS 1.3 external/resumption PSK binder computation and checking.

The binder is ``HMAC(finished_key, Transcript-Hash(Truncate(ClientHello)))``
with ``finished_key`` expanded from the binder key, and the binder key derived
from the early secret through the TLS 1.3 labelled HKDF.
"""

from __future__ import annotations

import hashlib
import hmac

_HASH_LEN = 32
_ERROR = "invalid psk binder"
_MAX_AGE = 2 ** 32 - 1


def _hmac(key, data):
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf_extract(salt, ikm):
    """HMAC-based extract step."""
    return _hmac(salt, ikm)


def hkdf_expand(secret, info, length):
    """HMAC-based expand step."""
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = _hmac(secret, block + info + bytes([counter]))
        out += block
        counter += 1
    return out[:length]


def expand_label(secret, label, context, length):
    """HKDF-Expand-Label with the TLS 1.3 label prefix and length framing."""
    if not isinstance(label, (bytes, bytearray)) or not isinstance(context, (bytes, bytearray)):
        raise ValueError(_ERROR)
    full_label = b"tls13 " + bytes(label)
    info = (
        length.to_bytes(2, "big")
        + len(full_label).to_bytes(1, "big")
        + full_label
        + len(context).to_bytes(1, "big")
        + bytes(context)
    )
    return hkdf_expand(secret, info, length)


def early_secret(psk):
    """HKDF-Extract with a zero-filled salt of the hash length."""
    if not isinstance(psk, (bytes, bytearray)) or not psk:
        raise ValueError(_ERROR)
    return hkdf_extract(b"\x00" * _HASH_LEN, bytes(psk))


def binder_key(psk, external=False):
    """Derive the external or resumption binder key."""
    label = b"ext binder" if external else b"res binder"
    empty_hash = hashlib.sha256(b"").digest()
    return expand_label(early_secret(psk), label, empty_hash, _HASH_LEN)


def finished_key(bkey):
    """Expand the finished key used to authenticate the transcript."""
    return expand_label(bkey, b"finished", b"", _HASH_LEN)


def compute_binder(psk, truncated_transcript, external=False):
    """Compute the binder for one truncated ClientHello transcript."""
    if not isinstance(truncated_transcript, (bytes, bytearray)):
        raise ValueError(_ERROR)
    if len(truncated_transcript) < 1:
        raise ValueError(_ERROR)
    transcript_hash = hashlib.sha256(bytes(truncated_transcript)).digest()
    return _hmac(finished_key(binder_key(psk, external)), transcript_hash)


def verify_binder(psk, truncated_transcript, binder, external=False):
    """Return True only for a full-length binder matching the transcript."""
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


def verify_binders(psk, truncated_transcript, identities, binders):
    """Check one binder per identity offer; any structural problem is False."""
    if not isinstance(identities, (list, tuple)) or not isinstance(binders, (list, tuple)):
        return False
    if not identities or len(identities) != len(binders):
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
        if not verify_binder(psk, truncated_transcript, binder):
            return False
    return True