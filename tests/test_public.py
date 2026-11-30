"""Public smoke tests for SSH strict key exchange handling."""

from __future__ import annotations

import hashlib

from kexstrict import (
    CLIENT_MARKER,
    DEBUG,
    EXT_INFO,
    IGNORE,
    KEX_ECDH_INIT,
    KEX_ECDH_REPLY,
    KEXINIT,
    NEWKEYS,
    SERVER_MARKER,
    UNIMPLEMENTED,
    audit_kex_packets,
    derive_keys,
    discard_guess,
    is_strict,
    negotiate,
    next_sequence,
    reset_sequence_numbers,
    run_kex,
)

SHARED = b"\x01\x02\x03\x04"
SESSION = b"\x10" * 32
HASH = b"\x20" * 32
SERVER = ["curve25519-sha256", SERVER_MARKER, "ext-info-s"]
CLIENT = ["curve25519-sha256", CLIENT_MARKER, "ext-info-c"]


def ref_keys(shared, session_id, exchange_hash, length=32):
    out = {}
    for letter in "abcdef":
        out[letter] = hashlib.sha256(
            shared + exchange_hash + letter.encode("ascii") + session_id
        ).digest()[:length]
    return out


def test_strict_needs_both_markers_in_the_first_kexinit() -> None:
    assert is_strict(SERVER, CLIENT) is True
    assert is_strict(["curve25519-sha256"], CLIENT) is False
    assert is_strict(SERVER, ["curve25519-sha256"]) is False
    assert is_strict(SERVER, CLIENT, initial=False) is False
    assert is_strict(["kex-strict-c-v01@openssh.com"], [SERVER_MARKER]) is False
    assert is_strict([SERVER_MARKER], [CLIENT_MARKER, "curve25519-sha256"]) is True


def test_negotiation_prefers_the_client_order_and_skips_markers() -> None:
    picked = negotiate(["a-kex", "b-kex"], ["b-kex", "a-kex"], initial=False)
    assert picked["kex"] == "b-kex"
    assert picked["strict"] is False
    markers = negotiate(["ext-info-s", SERVER_MARKER, "curve25519-sha256"], CLIENT)
    assert markers["kex"] == "curve25519-sha256"
    none = negotiate(["x-kex"], ["y-kex"], initial=False)
    assert none["kex"] is None
    assert none["reason"] == "no_common_kex"
    strict = negotiate(SERVER, CLIENT)
    assert strict["kex"] == "curve25519-sha256"
    assert strict["strict"] is True


def test_strict_kex_forbids_ignore_and_allows_ext_info() -> None:
    assert audit_kex_packets([KEXINIT, KEX_ECDH_INIT, KEX_ECDH_REPLY, NEWKEYS], True)["ok"] is True
    assert audit_kex_packets([KEXINIT, EXT_INFO, NEWKEYS], True)["ok"] is True
    ignore = audit_kex_packets([KEXINIT, IGNORE, NEWKEYS], True)
    assert ignore["ok"] is False
    assert ignore["disallowed"] == [IGNORE]
    assert audit_kex_packets([KEXINIT, DEBUG, NEWKEYS], True)["ok"] is False
    assert audit_kex_packets([KEXINIT, UNIMPLEMENTED, NEWKEYS], True)["ok"] is False
    assert audit_kex_packets([KEXINIT, IGNORE, DEBUG], False)["ok"] is True


def test_key_material_covers_secret_hash_and_session() -> None:
    keys = derive_keys(SHARED, SESSION, HASH)
    assert keys == ref_keys(SHARED, SESSION, HASH)
    assert set(keys) == set("abcdef")
    assert keys["a"] != keys["b"]
    assert derive_keys(SHARED, SESSION + b"x", HASH) != keys
    assert derive_keys(SHARED + b"x", SESSION, HASH) != keys
    assert derive_keys(SHARED, SESSION, HASH + b"x") != keys
    assert len(derive_keys(SHARED, SESSION, HASH, length=16)["a"]) == 16


def test_sequence_reset_and_full_exchange_order() -> None:
    state = {"seq_c2s": 5, "seq_s2c": 9}
    assert reset_sequence_numbers(state, True) == {"seq_c2s": 0, "seq_s2c": 0}
    assert state == {"seq_c2s": 5, "seq_s2c": 9}
    assert reset_sequence_numbers(state, False) == {"seq_c2s": 5, "seq_s2c": 9}
    counter = {"c2s": 0, "s2c": 0}
    assert next_sequence(counter, "c2s") == 0
    assert next_sequence(counter, "c2s") == 1
    assert counter["c2s"] == 2
    assert discard_guess(False) is True
    assert discard_guess(True) is False
    result = run_kex(
        SERVER, CLIENT, [KEXINIT, KEX_ECDH_INIT, NEWKEYS], SHARED, SESSION, HASH,
        {"seq_c2s": 4, "seq_s2c": 6},
    )
    assert result["stages"] == ["negotiate", "audit", "keys", "sequence"]
    assert result["keys"] == ref_keys(SHARED, SESSION, HASH)
    assert result["sequence"] == {"seq_c2s": 0, "seq_s2c": 0}
    failed = run_kex(
        SERVER, CLIENT, [KEXINIT, IGNORE, NEWKEYS], SHARED, SESSION, HASH,
        {"seq_c2s": 4, "seq_s2c": 6},
    )
    assert failed["reason"] == "unexpected_message"
    assert failed["stages"] == ["negotiate", "audit"]
    assert failed["sequence"] is None
    assert failed["keys"] is None