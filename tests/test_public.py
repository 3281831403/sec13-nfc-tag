"""Public checks for the NFC NDEF tag reader."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from ndefguard import (
    STAGES,
    check_lock,
    parse_message,
    parse_tlv,
    profile,
    read_tag,
    sign_records,
)

KEY = "aa" * 32
OTHER_KEY = "bb" * 32
LOCK = "ff0000"


def tlv(kind, value_hex):
    raw = bytes.fromhex(value_hex)
    if len(raw) < 0xFF:
        return bytes([kind, len(raw)]) + raw
    return bytes([kind, 0xFF]) + len(raw).to_bytes(2, "big") + raw


def record(tnf=1, type_hex="54", payload_hex="02", begin=False, end=False, short=True, chained=False):
    header = (0x80 if begin else 0) | (0x40 if end else 0) | (0x20 if chained else 0)
    header |= (0x10 if short else 0) | tnf
    body = bytes([header, len(bytes.fromhex(type_hex))])
    payload = bytes.fromhex(payload_hex)
    body += bytes([len(payload)]) if short else len(payload).to_bytes(4, "big")
    return body + bytes.fromhex(type_hex) + payload


def message(*records):
    return b"".join(records).hex()


def tag(body=None, lock=LOCK, control="010203", tail=b"\x00"):
    if body is None:
        body = message(record(begin=True, end=True))
    return (tlv(0x01, lock) + tlv(0x02, control) + tlv(0x03, body) + b"\xfe" + tail).hex()


def signed(records, key=KEY):
    body = "\n".join("%d|%s|%s" % (entry["tnf"], entry["type"], entry["payload"]) for entry in records)
    return hmac.new(bytes.fromhex(key), body.encode("ascii"), hashlib.sha256).hexdigest()[:32]


def test_tlv_walk_and_controls():
    front = profile()
    assert front["tlvs"] == {"lock": 1, "control": 2, "ndef": 3, "end": 254}
    assert front["max_memory"] == 1024 and front["stages"] == list(STAGES)

    parsed = parse_tlv(tag())
    assert parsed["state"] == "parsed" and parsed["stages"] == ["tlv"]
    assert parsed["lock"] == LOCK and parsed["control"] == "010203"
    assert parsed["ended"] is True
    assert [item["type"] for item in parsed["items"]] == [1, 2, 3]

    padded = parse_tlv("00" + tag())
    assert padded["lock"] == LOCK
    unknown = (tlv(0x05, "aabb") + tlv(0x01, LOCK) + tlv(0x02, "010203")
               + tlv(0x03, message(record(begin=True, end=True)))).hex()
    assert len(parse_tlv(unknown)["items"]) == 3

    for bad in (
        tag(tail=b"\x01"),
        tag(lock="ff00"),
        tag(control="0102"),
        tlv(0x01, LOCK).hex() + tlv(0x02, "010203").hex(),
        (tlv(0x01, LOCK) + tlv(0x02, "010203") + tlv(0x03, message(record(begin=True, end=True)))
         + tlv(0x03, message(record(begin=True, end=True)))).hex(),
        "0103ff",
        "03",
    ):
        with pytest.raises(ValueError):
            parse_tlv(bad)


def test_long_length_and_message_bounds():
    long_message = message(record(begin=True, end=True, short=False, payload_hex="ab" * 300))
    parsed = parse_tlv(tag(body=long_message))
    assert parsed["message"] == long_message
    assert len(bytes.fromhex(parsed["message"])) > 255

    small = message(record(begin=True, end=True, payload_hex="cd" * 10))
    assert parse_tlv(tag(body=small))["message"] == small

    with pytest.raises(ValueError):
        parse_tlv(tag(body=message(record(begin=True, end=True, short=False, payload_hex="ab" * 513))))
    with pytest.raises(ValueError):
        parse_tlv("03ff00")


def test_record_flags_and_forms():
    single = parse_message(message(record(begin=True, end=True)))
    assert len(single) == 1 and single[0]["begin"] is True and single[0]["end"] is True
    assert single[0]["tnf"] == 1 and single[0]["type"] == "54" and single[0]["payload"] == "02"

    pair = parse_message(message(record(begin=True), record(end=True, tnf=2, type_hex="75", payload_hex="0102")))
    assert len(pair) == 2 and pair[1]["payload"] == "0102" and pair[1]["tnf"] == 2

    empty = parse_message(message(record(begin=True, end=True, tnf=0, type_hex="", payload_hex="")))
    assert empty[0]["tnf"] == 0 and empty[0]["type"] == ""

    for bad in (
        message(record(end=True)),
        message(record(begin=True)),
        message(record(begin=True), record(end=True, begin=True)),
        message(record(begin=True, end=True, chained=True)),
        message(record(begin=True, end=True, tnf=7)),
        message(record(begin=True, end=True, tnf=0, type_hex="54")),
        message(record(begin=True, end=True, short=False, payload_hex="ab" * 513)),
        "",
        "80",
        "8054",
    ):
        with pytest.raises(ValueError):
            parse_message(bad)
    with pytest.raises(ValueError):
        parse_message("805401")


def test_lock_and_signature():
    assert check_lock("0000ff") == "0000ff"
    assert check_lock("ffffff", "0000ff") == "ffffff"
    with pytest.raises(ValueError):
        check_lock("000000", "0000ff")
    with pytest.raises(ValueError):
        check_lock("0000", "0000ff")
    with pytest.raises(ValueError):
        check_lock("0000ff", "00ff")

    records = parse_message(message(record(begin=True, end=True)))
    assert sign_records(records, KEY) == signed(records)
    assert len(sign_records(records, KEY)) == 32
    assert sign_records(records, OTHER_KEY) != signed(records)
    with pytest.raises(ValueError):
        sign_records([], KEY)
    with pytest.raises(ValueError):
        sign_records(records, "aa")


def test_read_tag_report_and_refusals():
    body = message(record(begin=True, end=True))
    report = read_tag(tag(body=body), KEY)
    assert report["state"] == "read" and report["stages"] == list(STAGES)
    assert report["count"] == 1 and report["lock"] == LOCK
    assert report["signature"] == signed(report["records"])
    assert read_tag(tag(body=body), KEY) == report

    refused = read_tag(tag(lock="000000"), KEY, "0000ff")
    assert refused["state"] == "rejected" and refused["stage"] == "lock"
    assert refused["stages"] == list(STAGES[:2])
    assert refused["records"] == [] and refused["signature"] == "" and refused["lock"] == ""

    bad_message = tlv(0x01, LOCK).hex() + tlv(0x02, "010203").hex() + tlv(0x03, message(record(end=True))).hex() + "fe"
    for document, stage, stages in (
        ("0103ff", "tlv", []),
        (bad_message, "message", list(STAGES[:1])),
    ):
        out = read_tag(document, KEY)
        assert out["stage"] == stage and out["stages"] == stages

    bad_key = read_tag(tag(body=body), "aa")
    assert bad_key["stage"] == "signature" and bad_key["stages"] == list(STAGES[:3])