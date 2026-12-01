"""SSH strict key exchange negotiation and bookkeeping.

The strict markers travel in the kex_algorithms name list of the very first
KEXINIT.  When both sides carry their marker the exchange is strict: only
KEXINIT, NEWKEYS, the ECDH messages and EXT_INFO are permitted until NEWKEYS
(IGNORE, DEBUG and UNIMPLEMENTED are violations) and the packet sequence
numbers of both directions restart at zero after NEWKEYS.
"""

from __future__ import annotations

import hashlib

CLIENT_MARKER = "kex-strict-c-v00@openssh.com"
SERVER_MARKER = "kex-strict-s-v00@openssh.com"
IGNORE = 2
UNIMPLEMENTED = 3
DEBUG = 4
EXT_INFO = 7
KEXINIT = 20
NEWKEYS = 21
KEX_ECDH_INIT = 30
KEX_ECDH_REPLY = 31
ALLOWED_STRICT = frozenset({KEXINIT, NEWKEYS, KEX_ECDH_INIT, KEX_ECDH_REPLY, EXT_INFO})
_ERROR = "invalid key exchange input"


def _algs(values):
    if not isinstance(values, (list, tuple)):
        raise ValueError(_ERROR)
    out = []
    for item in values:
        if not isinstance(item, str) or not item:
            raise ValueError(_ERROR)
        out.append(item)
    return out


def _is_kex(name):
    return "ext-info" not in name and "kex-strict" not in name


def is_strict(server_algs, client_algs, initial=True):
    """Strict only when both exact markers appear in the first kexinit.

    Markers seen during a rekey (``initial=False``) never (re)enable strict
    mode, and the marker strings must match byte for byte.
    """
    if not initial:
        return False
    client = _algs(client_algs)
    server = _algs(server_algs)
    return CLIENT_MARKER in client and SERVER_MARKER in server


def negotiate(server_algs, client_algs, initial=True):
    """Pick the first client algorithm the server also advertises.

    The client order decides; meta names such as ``ext-info-*`` and the
    ``kex-strict-*`` markers do not participate.  With no real common
    algorithm the negotiation fails instead of downgrading.
    """
    server = _algs(server_algs)
    client = _algs(client_algs)
    strict = is_strict(server, client, initial)
    server_set = set(server)
    for name in client:
        if name in server_set and _is_kex(name):
            return {"kex": name, "strict": strict, "reason": ""}
    return {"kex": None, "strict": strict, "reason": "no_common_kex"}


def audit_kex_packets(messages, strict):
    """Reject everything outside the strict-exchange whitelist.

    Inside a strict exchange only KEXINIT, NEWKEYS, the ECDH init/reply pair
    and EXT_INFO are allowed; IGNORE, DEBUG, UNIMPLEMENTED and any other type
    are violations.  Each distinct violating type is reported once, in order
    of first appearance.  Non-strict exchanges are not restricted.
    """
    if not isinstance(messages, (list, tuple)):
        raise ValueError(_ERROR)
    types = []
    for item in messages:
        if not isinstance(item, int) or isinstance(item, bool):
            raise ValueError(_ERROR)
        types.append(item)
    if not strict:
        return {"ok": True, "reason": "", "disallowed": []}
    disallowed = []
    for item in types:
        if item not in ALLOWED_STRICT and item not in disallowed:
            disallowed.append(item)
    if disallowed:
        return {"ok": False, "reason": "unexpected_message", "disallowed": disallowed}
    return {"ok": True, "reason": "", "disallowed": []}


def derive_keys(shared_secret, session_id, exchange_hash, length=32):
    """Derive the six SSH key letters from K, H, the letter and session id.

    Each letter is SHA-256 over the concatenation of the shared secret, the
    exchange hash, the ASCII letter and the session id; the digest may be
    truncated to ``length`` bytes.
    """
    if not isinstance(shared_secret, (bytes, bytearray)) or not shared_secret:
        raise ValueError(_ERROR)
    if not isinstance(session_id, (bytes, bytearray)) or not session_id:
        raise ValueError(_ERROR)
    if not isinstance(exchange_hash, (bytes, bytearray)) or not exchange_hash:
        raise ValueError(_ERROR)
    if not isinstance(length, int) or isinstance(length, bool) or length < 1:
        raise ValueError(_ERROR)
    keys = {}
    for letter in "abcdef":
        digest = hashlib.sha256(
            bytes(shared_secret)
            + bytes(exchange_hash)
            + letter.encode("ascii")
            + bytes(session_id)
        ).digest()
        keys[letter] = digest[:length]
    return keys


def reset_sequence_numbers(state, strict):
    """After new keys a strict exchange restarts both counters at zero.

    The input state is never mutated; a non-strict exchange keeps the current
    values.
    """
    if not isinstance(state, dict):
        raise ValueError(_ERROR)
    for name in ("seq_c2s", "seq_s2c"):
        if not isinstance(state.get(name), int) or isinstance(state.get(name), bool):
            raise ValueError(_ERROR)
    if not strict:
        return {"seq_c2s": state["seq_c2s"], "seq_s2c": state["seq_s2c"]}
    return {"seq_c2s": 0, "seq_s2c": 0}


def next_sequence(state, direction):
    """Return the current packet number for a direction, then advance it.

    An unknown direction name is an error.
    """
    if direction not in ("c2s", "s2c"):
        raise ValueError(_ERROR)
    if not isinstance(state, dict):
        raise ValueError(_ERROR)
    current = state.get(direction)
    if not isinstance(current, int) or isinstance(current, bool):
        raise ValueError(_ERROR)
    state[direction] = current + 1
    return current


def discard_guess(guess_correct):
    """A wrong first_kex_packet_follows guess costs one packet."""
    return not bool(guess_correct)


def run_kex(
    server_algs,
    client_algs,
    messages,
    shared_secret,
    session_id,
    exchange_hash,
    sequence,
    initial=True,
):
    """Run the four stages in order: negotiate, audit, derive, sequence.

    A failure in any stage fails the whole exchange: the key material and the
    sequence result stay empty and no later stage is recorded.  The same input
    always yields the same result and stage sequence.
    """
    stages = []
    result = {
        "stages": stages,
        "kex": None,
        "strict": False,
        "keys": None,
        "sequence": None,
        "reason": "",
    }
    negotiated = negotiate(server_algs, client_algs, initial)
    stages.append("negotiate")
    result["kex"] = negotiated["kex"]
    result["strict"] = negotiated["strict"]
    if negotiated["kex"] is None:
        result["reason"] = "no_common_kex"
        return result
    stages.append("audit")
    audit = audit_kex_packets(messages, negotiated["strict"])
    if not audit["ok"]:
        result["reason"] = audit["reason"]
        return result
    stages.append("keys")
    result["keys"] = derive_keys(shared_secret, session_id, exchange_hash)
    stages.append("sequence")
    result["sequence"] = reset_sequence_numbers(sequence, negotiated["strict"])
    return result