"""An independent checksum checker for the tests: full recomputation, no shortcuts.

flowmask itself never recomputes a checksum from scratch; it adjusts the
existing value (RFC 1624). This module parses a frame on its own and sums
every covered byte, so the two methods check each other. It only judges
headers and segments that were captured in full.
"""

from __future__ import annotations

import struct


def internet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def _ip_start(frame: bytes, linktype: int) -> int | None:
    if linktype == 1:
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8, 0x9100):
            ethertype = struct.unpack("!H", frame[offset + 2 : offset + 4])[0]
            offset += 4
        return offset if ethertype in (0x0800, 0x86DD) else None
    if linktype in (101, 12, 14, 228, 229):
        return 0
    if linktype in (0, 108):
        return 4
    if linktype == 113:
        return 16 if struct.unpack("!H", frame[14:16])[0] in (0x0800, 0x86DD) else None
    if linktype == 276:
        return 20 if struct.unpack("!H", frame[0:2])[0] in (0x0800, 0x86DD) else None
    return None


class Results(dict):
    """Checksum name -> is it correct; ``fields`` holds the checksum offsets seen."""

    def __init__(self) -> None:
        super().__init__()
        self.fields: set[int] = set()

    def note(self, name: str, ok: bool, offset: int) -> None:
        self[name] = ok
        self.fields.update((offset, offset + 1))


def check_frame(frame: bytes, linktype: int) -> Results:
    """Every checksum that can be judged from what was captured."""
    start = _ip_start(frame, linktype)
    results = Results()
    if start is not None:
        _check_ip(frame, start, len(frame), results, "")
    return results


def checksum_offsets(frame: bytes, linktype: int) -> set[int]:
    """Offsets of every checksum field present, judged or not (cut-short packets too)."""
    offsets: set[int] = set()
    start = _ip_start(frame, linktype)
    if start is not None:
        _offsets(frame, start, offsets, False)
    return offsets


def _offsets(frame: bytes, o: int, offsets: set[int], quoted: bool) -> None:
    if o >= len(frame):
        return
    if frame[o] >> 4 == 4:
        ihl = (frame[o] & 0x0F) * 4
        offsets.update((o + 10, o + 11))
        if len(frame) < o + 10 or ihl < 20:
            return
        if struct.unpack("!H", frame[o + 6 : o + 8])[0] & 0x1FFF:
            return
        proto, l4 = frame[o + 9], o + ihl
    elif frame[o] >> 4 == 6:
        if len(frame) < o + 40:
            return
        proto, l4 = _skip_extensions(frame, o + 6, o + 40)
    else:
        return
    position = {6: 16, 17: 6, 1: 2, 58: 2}.get(proto)
    if position is not None:
        offsets.update((l4 + position, l4 + position + 1))
    if proto in (1, 58) and len(frame) > l4 + 8 and not quoted:
        kind = frame[l4]
        if (proto == 1 and kind in (3, 4, 5, 11, 12)) or (proto == 58 and kind in (1, 2, 3, 4)):
            _offsets(frame, l4 + 8, offsets, True)
    if proto in (4, 41) and not quoted:
        _offsets(frame, l4, offsets, False)


def _check_ip(frame: bytes, o: int, limit: int, results: Results, prefix: str) -> None:
    if o >= limit:
        return
    version = frame[o] >> 4
    if version == 4:
        ihl = (frame[o] & 0x0F) * 4
        if ihl < 20 or o + ihl > limit:
            return
        results.note(prefix + "ipv4", internet_checksum(frame[o : o + ihl]) == 0, o + 10)
        total = struct.unpack("!H", frame[o + 2 : o + 4])[0]
        if "quoted" in prefix or o + total > limit:
            # A quoted header, or the packet was cut short: transport not judged.
            return
        if struct.unpack("!H", frame[o + 6 : o + 8])[0] & 0x3FFF:
            return  # a fragment
        proto = frame[o + 9]
        segment = frame[o + ihl : o + total]
        pseudo = frame[o + 12 : o + 20] + struct.pack("!BBH", 0, proto, len(segment))
        _check_l4(frame, proto, segment, pseudo, o + ihl, results, prefix, 4)
    elif version == 6:
        if o + 40 > limit:
            return
        length = struct.unpack("!H", frame[o + 4 : o + 6])[0]
        if "quoted" in prefix or o + 40 + length > limit:
            return
        proto, l4 = _skip_extensions(frame, o + 6, o + 40)
        segment = frame[l4 : o + 40 + length]
        pseudo = frame[o + 8 : o + 40] + struct.pack("!IxxxB", len(segment), proto)
        _check_l4(frame, proto, segment, pseudo, l4, results, prefix, 6)


def _skip_extensions(frame: bytes, next_at: int, position: int) -> tuple[int, int]:
    """Skip IPv6 hop-by-hop, routing and destination options headers."""
    proto = frame[next_at]
    while proto in (0, 43, 60) and position + 2 <= len(frame):
        proto, position = frame[position], position + (frame[position + 1] + 1) * 8
    return proto, position


def _check_l4(frame, proto, segment, pseudo, offset, results, prefix, version) -> None:
    if proto == 6 and len(segment) >= 20:
        results.note(prefix + "tcp", internet_checksum(pseudo + segment) == 0, offset + 16)
    elif proto == 17 and len(segment) >= 8:
        if segment[6:8] != b"\0\0" or version == 6:
            results.note(prefix + "udp", internet_checksum(pseudo + segment) == 0, offset + 6)
    elif proto == 1 and version == 4 and len(segment) >= 4:
        results.note(prefix + "icmp", internet_checksum(segment) == 0, offset + 2)
        if segment[0] in (3, 4, 5, 11, 12) and len(segment) > 8:
            _check_ip(frame, offset + 8, offset + len(segment), results, "quoted ")
    elif proto == 58 and len(segment) >= 4:
        results.note(prefix + "icmpv6", internet_checksum(pseudo + segment) == 0, offset + 2)
    elif proto in (4, 41):
        _check_ip(frame, offset, offset + len(segment), results, prefix + "inner ")
