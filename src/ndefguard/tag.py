"""NFC NDEF tag memory: TLVs, records, lock bytes and signature.

Tag memory is a byte string of TLVs.  A zero byte is padding, two fifty four
ends the list, one and two are the lock and memory control entries of exactly
three bytes each, three is the NDEF message and any other type is skipped by its
length.  A length byte below two fifty five is the length itself and two fifty
five announces a two byte big endian length, so a message may run to five
hundred twelve bytes.  Everything after the terminator must be zero, each tag
carries one lock entry, one control entry and one message, and a message holds
one or more records.  A record starts with a header whose top bits say first,
last, chained and short, whose low three bits are the type name form; chaining
is not supported, the first record is marked first, the last is marked last, the
records between carry neither mark, the empty form carries no type, and a short
record keeps its payload under two hundred fifty six bytes while every payload
stays at or below five hundred twelve bytes.  Lock bits may only be set, never
cleared.  The signature is the HMAC of every record type name form, type and
payload joined by pipes and separated by newlines under the tag key, truncated
to thirty two hex characters.  The walk is tlv, message, lock, signature and
report; any refused stage hands back an empty record table, empty lock, empty
signature and a zero count.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid ndef tag"
STAGES = ("tlv", "message", "lock", "signature", "report")

NULL_TLV = 0x00
LOCK_TLV = 0x01
CONTROL_TLV = 0x02
NDEF_TLV = 0x03
END_TLV = 0xFE
LONG_LENGTH_MARKER = 0xFF

MAX_MEMORY = 1024
MAX_VALUE = 512
MAX_PAYLOAD = 512
MAX_SHORT = 255
MAX_TNF = 6
LOCK_BYTES = 3
HEX_CHARS = "0123456789abcdefABCDEF"


def _hex(value, low, high):
    """Validate an even-length hex string whose length (chars) is in range."""
    if not isinstance(value, str) or not low <= len(value) <= high:
        raise ValueError(ERROR)
    if len(value) % 2 or any(char not in HEX_CHARS for char in value):
        raise ValueError(ERROR)
    return value


def profile():
    """Report the TLV numbers, the limits and the stage list."""
    return {
        "tlvs": {"lock": LOCK_TLV, "control": CONTROL_TLV, "ndef": NDEF_TLV, "end": END_TLV},
        "max_memory": MAX_MEMORY,
        "max_payload": MAX_PAYLOAD,
        "max_tnf": MAX_TNF,
        "lock_bytes": LOCK_BYTES,
        "stages": list(STAGES),
    }


def parse_tlv(data_hex):
    """Walk the tag memory and collect the lock, control and message entries.

    The walk understands padding zero bytes, the ``0xFE`` terminator (after
    which only zero bytes may follow), the one-byte length form and the
    ``0xFF`` marker followed by a two-byte big endian length.  A valid tag has
    exactly one lock TLV, one control TLV (both fixed at three value bytes)
    and one NDEF message TLV; every other TLV type is skipped by its length.
    """
    raw = bytes.fromhex(_hex(data_hex, 0, 2 * MAX_MEMORY))
    index = 0
    items = []
    counts = {LOCK_TLV: 0, CONTROL_TLV: 0, NDEF_TLV: 0}
    values = {}
    ended = False

    while index < len(raw):
        kind = raw[index]
        index += 1

        if kind == NULL_TLV:
            # A zero byte is filler padding and carries no length.
            continue

        if kind == END_TLV:
            ended = True
            # The terminator is the last meaningful byte: the tail must be
            # nothing but zero padding.
            if any(byte != NULL_TLV for byte in raw[index:]):
                raise ValueError(ERROR)
            break

        if index >= len(raw):
            raise ValueError(ERROR)

        length_byte = raw[index]
        index += 1
        if length_byte == LONG_LENGTH_MARKER:
            # 0xFF announces a two-byte big endian length.
            if index + 2 > len(raw):
                raise ValueError(ERROR)
            length = int.from_bytes(raw[index:index + 2], "big")
            index += 2
        else:
            # Any other length byte is the length itself (0..254).
            length = length_byte

        if length > MAX_VALUE or index + length > len(raw):
            raise ValueError(ERROR)

        value = raw[index:index + length]
        index += length

        if kind in counts:
            counts[kind] += 1
            values[kind] = value.hex()
            items.append({"type": kind, "value": value.hex()})
        # Unknown TLV types are skipped purely by their declared length.

    if counts[LOCK_TLV] != 1 or counts[CONTROL_TLV] != 1 or counts[NDEF_TLV] != 1:
        raise ValueError(ERROR)
    if len(bytes.fromhex(values[LOCK_TLV])) != LOCK_BYTES:
        raise ValueError(ERROR)
    if len(bytes.fromhex(values[CONTROL_TLV])) != LOCK_BYTES:
        raise ValueError(ERROR)

    return {
        "state": "parsed",
        "stage": "tlv",
        "stages": list(STAGES[:1]),
        "items": items,
        "lock": values[LOCK_TLV],
        "control": values[CONTROL_TLV],
        "message": values[NDEF_TLV],
        "ended": ended,
    }


def parse_message(value_hex):
    """Split the NDEF message into records and check every record rule."""
    raw = bytes.fromhex(_hex(value_hex, 2, 2 * MAX_MEMORY))

    index = 0
    records = []
    while index < len(raw):
        header = raw[index]
        index += 1

        begin = bool(header & 0x80)
        end = bool(header & 0x40)
        chained = bool(header & 0x20)
        short = bool(header & 0x10)
        tnf = header & 0x07

        if tnf > MAX_TNF:
            raise ValueError(ERROR)
        if chained:
            # Fragmentation/chaining is not supported.
            raise ValueError(ERROR)

        if index >= len(raw):
            raise ValueError(ERROR)
        type_len = raw[index]
        index += 1

        if short:
            if index >= len(raw):
                raise ValueError(ERROR)
            payload_len = raw[index]
            index += 1
            if payload_len > MAX_SHORT:
                raise ValueError(ERROR)
        else:
            if index + 4 > len(raw):
                raise ValueError(ERROR)
            payload_len = int.from_bytes(raw[index:index + 4], "big")
            index += 4

        if payload_len > MAX_PAYLOAD:
            raise ValueError(ERROR)
        if index + type_len + payload_len > len(raw):
            raise ValueError(ERROR)

        type_hex = raw[index:index + type_len].hex()
        index += type_len
        payload_hex = raw[index:index + payload_len].hex()
        index += payload_len

        # The empty type name form carries no type at all.
        if tnf == 0 and type_len != 0:
            raise ValueError(ERROR)

        records.append({
            "tnf": tnf,
            "type": type_hex,
            "payload": payload_hex,
            "begin": begin,
            "end": end,
            "short": short,
        })

    if not records:
        raise ValueError(ERROR)

    # The first record carries the first marker, the last carries the last
    # marker, and every middle record carries neither.  A lone record must
    # carry both markers.
    last_index = len(records) - 1
    for position, record in enumerate(records):
        if record["begin"] != (position == 0):
            raise ValueError(ERROR)
        if record["end"] != (position == last_index):
            raise ValueError(ERROR)

    return records


def check_lock(lock_hex, previous_hex="000000"):
    """Validate a three-byte lock word and enforce monotone set bits.

    Lock bits may only be set, never cleared: every bit already set in the
    previous round's lock byte must still be set in the fresh lock byte.
    """
    fresh = _hex(lock_hex, 2 * LOCK_BYTES, 2 * LOCK_BYTES)
    previous = _hex(previous_hex, 2 * LOCK_BYTES, 2 * LOCK_BYTES)

    fresh_bits = int(fresh, 16)
    previous_bits = int(previous, 16)
    if (fresh_bits & previous_bits) != previous_bits:
        raise ValueError(ERROR)

    return fresh


def signature_body(records):
    """Build the signed text: ``tnf|type|payload`` per record, newline joined."""
    return "\n".join(
        "%d|%s|%s" % (entry["tnf"], entry["type"], entry["payload"])
        for entry in records
    )


def sign_records(records, key):
    """Authenticate the record body with the tag key and truncate to 32 hex."""
    key_hex = _hex(key, 2 * 32, 2 * 32)
    if not isinstance(records, list) or not records:
        raise ValueError(ERROR)

    body = signature_body(records)
    digest = hmac.new(
        bytes.fromhex(key_hex), body.encode("ascii"), hashlib.sha256
    ).hexdigest()
    return digest[:32]


def _reject(stage, reason):
    """Build the uniform refusal report: empty table/lock/signature, zero count."""
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "records": [],
        "lock": "",
        "signature": "",
        "count": 0,
    }


def read_tag(data_hex, key, previous_lock="000000"):
    """Walk tlv, message, lock, signature and report for one tag read.

    Any stage that refuses the document produces the canonical empty refusal
    report (empty record table, empty lock, empty signature, zero count).
    A repeated read of the same tag with the same previous lock is deterministic.
    """
    try:
        parsed = parse_tlv(data_hex)
    except ValueError:
        return _reject("tlv", "malformed_tlv")

    try:
        records = parse_message(parsed["message"])
    except ValueError:
        return _reject("message", "malformed_message")

    try:
        lock = check_lock(parsed["lock"], previous_lock)
    except ValueError:
        return _reject("lock", "lock_refused")

    try:
        signature = sign_records(records, key)
    except ValueError:
        return _reject("signature", "signature_refused")

    return {
        "state": "read",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "records": [dict(entry) for entry in records],
        "lock": lock,
        "signature": signature,
        "count": len(records),
    }
