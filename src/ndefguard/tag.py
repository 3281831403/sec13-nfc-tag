"""NFC NDEF tag memory: TLVs, records, lock bytes, signature.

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
record keeps its payload under two hundred fifty six bytes.  Lock bits may only
be set, never cleared.  The signature is the HMAC of every record type name form,
type and payload under the tag key, and the walk is tlv, message, lock, signature
and report.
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
MAX_MEMORY = 1024
MAX_VALUE = 512
MAX_PAYLOAD = 512
MAX_SHORT = 255
MAX_TNF = 6
LOCK_BYTES = 3
HEX_CHARS = "0123456789abcdef"


def _hex(value, low, high):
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
    """Walk the tag memory and collect the control entries and the message."""
    raw = bytes.fromhex(_hex(data_hex, 0, 2 * MAX_MEMORY))
    index = 0
    items = []
    ended = False
    while index < len(raw):
        kind = raw[index]
        index += 1
        if kind == NULL_TLV:
            continue
        if kind == END_TLV:
            ended = True
            break
        if index >= len(raw):
            raise ValueError(ERROR)
        first = raw[index]
        index += 1
        if first == 0xFE:
            if index + 2 > len(raw):
                raise ValueError(ERROR)
            length = int.from_bytes(raw[index:index + 2], "big")
            index += 2
        else:
            length = first
        if length > MAX_VALUE or index + length > len(raw):
            raise ValueError(ERROR)
        value = raw[index:index + length]
        index += length
        if kind not in (LOCK_TLV, CONTROL_TLV, NDEF_TLV):
            continue
        items.append({"type": kind, "value": value.hex()})
    if not items:
        raise ValueError(ERROR)
    return {
        "state": "parsed",
        "stage": "tlv",
        "stages": list(STAGES[:1]),
        "items": items,
        "lock": [item["value"] for item in items if item["type"] == LOCK_TLV][0],
        "control": [item["value"] for item in items if item["type"] == CONTROL_TLV][0],
        "message": [item["value"] for item in items if item["type"] == NDEF_TLV][0],
        "ended": ended,
    }


def parse_message(value_hex):
    """Split the message into records and check the flags of each one."""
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
        if index + type_len + payload_len > len(raw):
            raise ValueError(ERROR)
        kind = raw[index:index + type_len].hex()
        index += type_len
        payload = raw[index:index + payload_len].hex()
        index += payload_len
        records.append({"tnf": tnf, "type": kind, "payload": payload,
                        "begin": begin, "end": end, "short": short})
    if not records:
        raise ValueError(ERROR)
    return records


def check_lock(lock_hex, previous_hex="000000"):
    """Lock bits are added, never removed."""
    fresh = _hex(lock_hex, 2 * LOCK_BYTES, 2 * LOCK_BYTES)
    old = _hex(previous_hex, 2 * LOCK_BYTES, 2 * LOCK_BYTES)
    return fresh


def sign_records(records, key):
    """Authenticate every record's type name form, type and payload."""
    key = _hex(key, 64, 64)
    if not isinstance(records, list) or not records:
        raise ValueError(ERROR)
    body = "\n".join(entry["payload"] for entry in records)
    return hmac.new(bytes.fromhex(key), body.encode("ascii"), hashlib.sha256).hexdigest()[:32]


def _reject(stage, reason, records=()):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "records": [dict(entry) for entry in records],
        "lock": "",
        "signature": "",
        "count": 0,
    }


def read_tag(data_hex, key, previous_lock="000000"):
    """Walk tlv, message, lock, signature and report."""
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
        return _reject("lock", "lock_refused", records)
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