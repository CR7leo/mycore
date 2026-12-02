"""TPDU conversion for the numeric GSM7/UCS2, no-TP-VP contract vectors."""
from .model_errors import Rejected


def semi_octets(digits):
    padded = digits + ("f" if len(digits) % 2 else "")
    return bytes.fromhex("".join(padded[i + 1] + padded[i] for i in range(0, len(padded), 2)))


def delivery(submit_hex, sender, now):
    raw = bytes.fromhex(submit_hex)
    if len(raw) < 8:
        raise Rejected(422, "invalid_tpdu")
    flags, _, length, toa = raw[:4]
    if flags & 3 != 1 or flags & 0x18:
        raise Rejected(422, "unsupported")
    end = 4 + (length + 1) // 2
    if not 1 <= length <= 15 or len(raw) < end + 3 or not toa & 0x80:
        raise Rejected(422, "invalid_tpdu")
    swapped = raw[4:end].hex()
    digits = "".join(swapped[i + 1] + swapped[i] for i in range(0, len(swapped), 2))[:length]
    if not digits.isdecimal() or semi_octets(digits) != raw[4:end]:
        raise Rejected(422, "invalid_tpdu")
    destination = dict(digits=digits, ton=(toa >> 4) & 7, npi=toa & 15)
    pid, dcs, udl = raw[end:end + 3]
    user_data = raw[end + 3:]
    if dcs not in (0, 8):
        raise Rejected(422, "unsupported")
    expected = (udl * 7 + 7) // 8 if dcs == 0 else udl
    if expected != len(user_data) or expected > 140:
        raise Rejected(422, "invalid_tpdu")
    udhi = flags & 0x40
    if udhi and not user_data:
        raise Rejected(422, "invalid_tpdu")
    header = user_data[0] + 1 if udhi else 0
    if header > expected or (dcs == 8 and (expected - header) % 2):
        raise Rejected(422, "invalid_tpdu")
    address = bytes((len(sender["digits"]), 128 | sender["ton"] << 4 | sender["npi"]))
    scts = semi_octets(now.strftime("%y%m%d%H%M%S") + "00")
    mt = bytes((4 | udhi,)) + address + semi_octets(sender["digits"]) + bytes((pid, dcs)) + scts + raw[end + 2:]
    return destination, mt.hex(), bool(flags & 0x20)
