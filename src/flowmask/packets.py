"""One captured packet: where its addresses are, which checksums cover them, and fixing them.

``walk`` reads a packet as far as it was captured and returns a ``Layout``:
the address fields flowmask rewrites (``Slot``), the checksum fields that cover
them (``Checksum``), and labelled regions used to say where a leftover sits.
Nothing here trusts a length field beyond the bytes actually captured.

Checksums are updated incrementally (RFC 1624, equation 3): for every 16-bit
word that changed, HC' = ~(~HC + ~m + m'). This needs only the checksum field
and the changed words, not the rest of the packet, so it works on packets cut
short by the capture's snapshot length and on IP fragments (the first fragment
holds the checksum of the whole datagram). A checksum that was correct stays
correct, and one that was wrong stays wrong by the same amount.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

# Link-layer types (https://www.tcpdump.org/linktypes.html)
LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_LOOP = 108
LINKTYPE_LINUX_SLL = 113
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_LINUX_SLL2 = 276
RAW_TYPES = {LINKTYPE_RAW, 12, 14}  # 12 and 14 are DLT_RAW on some systems

SUPPORTED_LINKTYPES = {
    LINKTYPE_NULL: "BSD loopback",
    LINKTYPE_ETHERNET: "Ethernet",
    LINKTYPE_RAW: "raw IP",
    12: "raw IP",
    14: "raw IP",
    LINKTYPE_LOOP: "OpenBSD loopback",
    LINKTYPE_LINUX_SLL: "Linux cooked",
    LINKTYPE_IPV4: "raw IPv4",
    LINKTYPE_IPV6: "raw IPv6",
    LINKTYPE_LINUX_SLL2: "Linux cooked v2",
}

HW_HINT = " (hardware addresses are kept)"
VLAN_TYPES = {0x8100, 0x88A8, 0x9100}
ICMP_ERRORS = {3, 4, 5, 11, 12}  # destination unreachable, source quench, redirect, ...
ICMP6_ERRORS = {1, 2, 3, 4}
UDP_PORTS = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    123: "NTP",
    137: "NetBIOS name service",
    138: "NetBIOS datagram",
    161: "SNMP",
    443: "QUIC",
    500: "IKE",
    546: "DHCPv6",
    547: "DHCPv6",
    1900: "SSDP",
    3478: "STUN",
    3702: "WS-Discovery",
    4500: "IPsec NAT-T",
    5060: "SIP",
    5351: "NAT-PMP/PCP",
    5353: "mDNS",
    5355: "LLMNR",
    19302: "STUN",
}
TCP_PORTS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    443: "TLS",
    445: "SMB",
    554: "RTSP",
    5060: "SIP",
    8080: "HTTP",
    8443: "TLS",
}


@dataclass(frozen=True)
class Slot:
    offset: int
    size: int  # 4 or 16
    where: str


@dataclass(frozen=True)
class Checksum:
    field: int  # offset of the 16-bit checksum
    start: int  # the bytes it covers, as far as captured
    end: int
    pseudo: tuple[int, ...]  # address slots it covers through a pseudo-header
    pseudo_size: int
    zero_means_none: bool  # UDP: a zero checksum means "not computed"
    depth: int  # inner checksums are fixed before outer ones that cover them
    name: str


@dataclass(frozen=True)
class Region:
    start: int
    end: int
    label: str
    app: str = ""  # "DHCP", "DNS", ... for a closer look at leftovers


@dataclass
class Layout:
    slots: list[Slot] = field(default_factory=list)
    sums: list[Checksum] = field(default_factory=list)
    regions: list[Region] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # what was not followed, and why


def _u16(buf, offset: int) -> int:
    return (buf[offset] << 8) | buf[offset + 1]


# Walking ------------------------------------------------------------------------


def walk(buf, linktype: int) -> Layout:
    layout = Layout()
    n = len(buf)
    if linktype == LINKTYPE_ETHERNET:
        _ethernet(buf, 0, layout)
    elif linktype in RAW_TYPES or linktype in (LINKTYPE_IPV4, LINKTYPE_IPV6):
        _ip(buf, 0, layout, 0, n)
    elif linktype in (LINKTYPE_NULL, LINKTYPE_LOOP):
        if n >= 4:
            layout.regions.append(Region(0, 4, "loopback header"))
            _ip(buf, 4, layout, 0, n)
    elif linktype == LINKTYPE_LINUX_SLL:
        if n >= 16:
            layout.regions.append(Region(0, 16, "Linux cooked header"))
            layout.regions.append(Region(6, 14, "Linux cooked link-layer address" + HW_HINT))
            _ethertype(buf, 16, _u16(buf, 14), layout, 0)
    elif linktype == LINKTYPE_LINUX_SLL2:
        if n >= 20:
            layout.regions.append(Region(0, 20, "Linux cooked v2 header"))
            layout.regions.append(Region(12, 20, "Linux cooked link-layer address" + HW_HINT))
            _ethertype(buf, 20, _u16(buf, 0), layout, 0)
    else:
        layout.notes.append(f"link-layer type {linktype} is not supported")
    return layout


def _ethernet(buf, offset: int, layout: Layout) -> None:
    n = len(buf)
    if n < offset + 14:
        layout.regions.append(Region(offset, n, "Ethernet header (cut short)"))
        return
    layout.regions.append(Region(offset, offset + 14, "Ethernet header"))
    layout.regions.append(Region(offset, offset + 6, "Ethernet destination address" + HW_HINT))
    layout.regions.append(Region(offset + 6, offset + 12, "Ethernet source address" + HW_HINT))
    ethertype = _u16(buf, offset + 12)
    position = offset + 14
    while ethertype in VLAN_TYPES and position + 4 <= n:
        layout.regions.append(Region(position, position + 4, "VLAN tag"))
        ethertype = _u16(buf, position + 2)
        position += 4
    _ethertype(buf, position, ethertype, layout, 0)


def _ethertype(buf, offset: int, ethertype: int, layout: Layout, depth: int) -> None:
    n = len(buf)
    if ethertype == 0x0800 or ethertype == 0x86DD:
        _ip(buf, offset, layout, depth, n)
    elif ethertype in (0x0806, 0x8035):
        _arp(buf, offset, layout)
    elif ethertype == 0x8864 and offset + 8 <= n:  # PPPoE session
        layout.regions.append(Region(offset, offset + 8, "PPPoE header"))
        protocol = _u16(buf, offset + 6)
        if protocol in (0x0021, 0x0057):
            _ip(buf, offset + 8, layout, depth, n)
        else:
            layout.notes.append(f"PPP protocol 0x{protocol:04x} is not followed")
    elif ethertype in (0x8847, 0x8848):  # MPLS: skip labels to the bottom of the stack
        position = offset
        while position + 4 <= n:
            bottom = buf[position + 2] & 0x01
            position += 4
            if bottom:
                layout.regions.append(Region(offset, position, "MPLS labels"))
                _ip(buf, position, layout, depth, n)
                return
    elif ethertype > 1500:
        layout.notes.append(f"EtherType 0x{ethertype:04x} is not followed")
        layout.regions.append(Region(offset, n, f"EtherType 0x{ethertype:04x} payload"))


def _ip(buf, offset: int, layout: Layout, depth: int, limit: int, quoted: bool = False) -> None:
    if offset >= limit:
        return
    version = buf[offset] >> 4
    if version == 4:
        _ipv4(buf, offset, layout, depth, limit, quoted)
    elif version == 6:
        _ipv6(buf, offset, layout, depth, limit, quoted)
    else:
        layout.notes.append(f"IP version {version} at byte {offset}")


def _arp(buf, offset: int, layout: Layout) -> None:
    n = len(buf)
    if offset + 8 > n:
        return
    ptype = _u16(buf, offset + 2)
    hlen, plen = buf[offset + 4], buf[offset + 5]
    end = min(n, offset + 8 + 2 * hlen + 2 * plen)
    layout.regions.append(Region(offset, end, "ARP"))
    if ptype == 0x0800 and plen == 4:
        layout.slots.append(Slot(offset + 8 + hlen, 4, "ARP sender address"))
        layout.slots.append(Slot(offset + 8 + 2 * hlen + 4, 4, "ARP target address"))


def _ipv4(buf, o: int, layout: Layout, depth: int, limit: int, quoted: bool) -> None:
    n = limit
    prefix = "quoted " if quoted else ""
    ihl = (buf[o] & 0x0F) * 4
    layout.slots.append(Slot(o + 12, 4, f"{prefix}IPv4 source"))
    layout.slots.append(Slot(o + 16, 4, f"{prefix}IPv4 destination"))
    header_end = min(n, o + max(ihl, 20))
    layout.regions.append(Region(o, header_end, f"{prefix}IPv4 header"))
    if ihl < 20:
        layout.notes.append(f"{prefix}IPv4 header length {ihl} is below 20")
        layout.sums.append(
            Checksum(o + 10, o, min(n, o + 20), (), 4, False, depth + 1, f"{prefix}IPv4 header")
        )
        return
    layout.sums.append(
        Checksum(o + 10, o, header_end, (), 4, False, depth + 1, f"{prefix}IPv4 header")
    )
    if ihl > 20:
        layout.regions.append(Region(o + 20, header_end, f"{prefix}IPv4 options"))
    if o + 10 > n:
        return
    total = _u16(buf, o + 2) if o + 4 <= n else 0
    end = min(n, o + total) if total >= ihl and not quoted else n
    fragment = _u16(buf, o + 6) & 0x1FFF if o + 8 <= n else 0
    l4 = o + ihl
    if fragment:
        layout.regions.append(Region(l4, end, f"{prefix}IPv4 fragment data"))
        return
    _transport(buf, buf[o + 9], l4, end, (o + 12, o + 16), 4, layout, depth, quoted, 4)


def _ipv6(buf, o: int, layout: Layout, depth: int, limit: int, quoted: bool) -> None:
    n = limit
    prefix = "quoted " if quoted else ""
    layout.slots.append(Slot(o + 8, 16, f"{prefix}IPv6 source"))
    layout.slots.append(Slot(o + 24, 16, f"{prefix}IPv6 destination"))
    layout.regions.append(Region(o, min(n, o + 40), f"{prefix}IPv6 header"))
    if o + 40 > n:
        return
    payload = _u16(buf, o + 4)
    end = min(n, o + 40 + payload) if payload and not quoted else n
    next_header = buf[o + 6]
    position = o + 40
    routed = False
    while position + 8 <= end:
        if next_header in (0, 60, 43, 51):
            size = (buf[position + 1] + 2) * 4 if next_header == 51 else (buf[position + 1] + 1) * 8
            if next_header == 43:
                layout.regions.append(
                    Region(position, min(end, position + size), f"{prefix}IPv6 routing header")
                )
                routed = routed or buf[position + 3] > 0
            else:
                layout.regions.append(
                    Region(position, min(end, position + size), f"{prefix}IPv6 extension header")
                )
            next_header = buf[position]
            position += size
        elif next_header == 44:
            fragment = _u16(buf, position + 2) >> 3
            next_header = buf[position]
            position += 8
            if fragment:
                layout.regions.append(Region(position, end, f"{prefix}IPv6 fragment data"))
                return
        else:
            break
    # With a routing header, the pseudo-header holds the final destination,
    # which is in the routing header, not the destination field.
    pseudo = (o + 8,) if routed else (o + 8, o + 24)
    _transport(buf, next_header, position, end, pseudo, 16, layout, depth, quoted, 6)


def _transport(buf, protocol, l4, end, pseudo, size, layout, depth, quoted, version) -> None:
    n = end
    prefix = "quoted " if quoted else ""
    if l4 >= n:
        return
    if protocol == 6:
        if l4 + 18 <= n:
            layout.sums.append(
                Checksum(l4 + 16, l4, n, pseudo, size, False, depth + 1, f"{prefix}TCP")
            )
        if l4 + 13 <= n:
            header = min(n, l4 + max(20, (buf[l4 + 12] >> 4) * 4))
            sport, dport = _u16(buf, l4), _u16(buf, l4 + 2)
            layout.regions.append(Region(l4, header, f"{prefix}TCP header"))
            app = TCP_PORTS.get(sport) or TCP_PORTS.get(dport) or ""
            label = f"{prefix}TCP {sport}→{dport} payload" + (f" ({app})" if app else "")
            layout.regions.append(Region(header, n, label, app))
    elif protocol in (17, 136):
        name = "UDP" if protocol == 17 else "UDP-Lite"
        if l4 + 8 <= n:
            layout.sums.append(
                Checksum(l4 + 6, l4, n, pseudo, size, protocol == 17, depth + 1, f"{prefix}{name}")
            )
        if l4 + 4 <= n:
            sport, dport = _u16(buf, l4), _u16(buf, l4 + 2)
            layout.regions.append(Region(l4, min(n, l4 + 8), f"{prefix}{name} header"))
            app = UDP_PORTS.get(sport) or UDP_PORTS.get(dport) or ""
            label = f"{prefix}{name} {sport}→{dport} payload" + (f" ({app})" if app else "")
            layout.regions.append(Region(min(n, l4 + 8), n, label, app))
    elif protocol == 1 and version == 4:
        if l4 + 4 <= n:
            layout.sums.append(Checksum(l4 + 2, l4, n, (), 4, False, depth + 1, f"{prefix}ICMP"))
        kind = buf[l4]
        layout.regions.append(Region(l4, n, f"{prefix}ICMP type {kind} message"))
        if kind == 5:
            layout.slots.append(Slot(l4 + 4, 4, f"{prefix}ICMP redirect gateway"))
        if kind in ICMP_ERRORS and not quoted and l4 + 8 < n:
            _ip(buf, l4 + 8, layout, depth + 1, n, quoted=True)
    elif protocol == 58:
        if l4 + 4 <= n:
            layout.sums.append(
                Checksum(l4 + 2, l4, n, pseudo, size, False, depth + 1, f"{prefix}ICMPv6")
            )
        kind = buf[l4]
        layout.regions.append(Region(l4, n, f"{prefix}ICMPv6 type {kind} message"))
        if kind in (135, 136, 137):  # neighbour discovery: the address resolved
            layout.slots.append(Slot(l4 + 8, 16, f"{prefix}neighbour discovery target"))
        if kind == 137:
            layout.slots.append(Slot(l4 + 24, 16, f"{prefix}redirect destination"))
        if kind in ICMP6_ERRORS and not quoted and l4 + 8 < n:
            _ip(buf, l4 + 8, layout, depth + 1, n, quoted=True)
    elif protocol in (4, 41) and not quoted:  # IP in IP, IPv6 in IP
        _ip(buf, l4, layout, depth + 1, n)
    else:
        names = {47: "GRE", 50: "ESP", 51: "AH", 2: "IGMP", 132: "SCTP", 89: "OSPF"}
        name = names.get(protocol, f"IP protocol {protocol}")
        layout.regions.append(Region(l4, n, f"{prefix}{name} payload"))


# Rewriting ----------------------------------------------------------------------


def _fold(total: int) -> int:
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total


def _word(data, position: int, start: int, end: int) -> int:
    """The 16-bit word at ``position``, counting only bytes in [start, end) that were captured."""
    high = data[position] if start <= position < end and position < len(data) else 0
    low = data[position + 1] if start <= position + 1 < end and position + 1 < len(data) else 0
    return (high << 8) | low


def _adjust(total: int, old, new, positions: set[int], start: int, end: int) -> int:
    for position in positions:
        total += (~_word(old, position, start, end) & 0xFFFF) + _word(new, position, start, end)
    return total


@dataclass
class Result:
    replaced: int = 0
    partial: int = 0
    sums_changed: int = 0
    names: int = 0


def _blocked(layout: Layout) -> list[tuple[int, int]]:
    """Where a name is never written: address and checksum fields, and fragment data
    (whose transport checksum is in another packet)."""
    spans = [(s.offset, s.offset + s.size) for s in layout.slots]
    spans += [(c.field, c.field + 2) for c in layout.sums]
    spans += [(r.start, r.end) for r in layout.regions if r.label.endswith("fragment data")]
    return spans


def rewrite(buf: bytearray, layout: Layout, replace, edits=()) -> Result:
    """Rewrite client addresses and device names in place, and fix the checksums
    that cover them.

    ``replace(packed, size)`` returns the bytes to write (as many as ``packed``
    holds) or None to leave the field alone. ``edits`` are (offset, bytes)
    pairs for device names, each the same length as what it replaces.
    """
    result = Result()
    original = bytes(buf)
    changed: list[tuple[int, int]] = []
    for slot in layout.slots:
        available = min(slot.size, len(buf) - slot.offset)
        if available <= 0:
            continue
        old = original[slot.offset : slot.offset + available]
        new = replace(old, slot.size)
        if new is None or new == old:
            continue
        buf[slot.offset : slot.offset + available] = new
        changed.append((slot.offset, slot.offset + available))
        result.replaced += 1
        if available < slot.size:
            result.partial += 1
    if edits:
        blocked = _blocked(layout)
        for offset, new in edits:
            end = offset + len(new)
            if end > len(buf) or any(lo < end and hi > offset for lo, hi in blocked):
                continue  # left as it was; verification reports it
            if original[offset:end] == new:
                continue
            buf[offset:end] = new
            changed.append((offset, end))
            result.names += 1
    if not changed:
        return result
    for checksum in sorted(layout.sums, key=lambda c: -c.depth):
        if checksum.field + 2 > len(buf):
            continue  # the checksum itself was not captured
        value = _u16(buf, checksum.field)
        if checksum.zero_means_none and value == 0:
            continue
        total = ~value & 0xFFFF
        own = (checksum.field, checksum.field + 2)
        positions: set[int] = set()
        for lo, hi in changed:
            if (lo, hi) == own:
                continue
            lo, hi = max(lo, checksum.start), min(hi, checksum.end)
            for byte in range(lo, hi):
                positions.add(byte - (byte - checksum.start) % 2)
        total = _adjust(total, original, buf, positions, checksum.start, checksum.end)
        for slot_offset in checksum.pseudo:
            end = slot_offset + checksum.pseudo_size
            if any(lo < end and hi > slot_offset for lo, hi in changed):
                words = set(range(slot_offset, end, 2))
                total = _adjust(total, original, buf, words, slot_offset, end)
        updated = ~_fold(total) & 0xFFFF
        if checksum.zero_means_none and updated == 0:
            updated = 0xFFFF
        if updated != value:
            struct.pack_into("!H", buf, checksum.field, updated)
            changed.append(own)
            result.sums_changed += 1
    return result


# Describing where a leftover sits -----------------------------------------------


def describe(buf, layout: Layout, offset: int) -> str:
    """Where in the packet ``offset`` lies, as closely as can be told."""
    for slot in layout.slots:
        if slot.offset <= offset < slot.offset + slot.size:
            return f"{slot.where} (not rewritten)"
    inside = [r for r in layout.regions if r.start <= offset < r.end]
    if not inside:
        return "a part of the packet flowmask does not read"
    region = min(inside, key=lambda r: r.end - r.start)
    detail = ""
    if region.app == "DHCP":
        detail = _dhcp_field(buf, region.start, offset)
    elif region.app in ("DNS", "mDNS", "LLMNR"):
        detail = _dns_part(buf, region.start, region.end, offset)
    return region.label + (f", {detail}" if detail else "")


DHCP_FIXED = {
    12: "ciaddr (client address)",
    16: "yiaddr (address offered)",
    20: "siaddr (server address)",
    24: "giaddr (relay address)",
}
DHCP_OPTIONS = {
    1: "subnet mask",
    3: "router",
    6: "DNS servers",
    12: "host name",
    28: "broadcast address",
    50: "requested address",
    54: "server identifier",
    61: "client identifier",
    81: "client FQDN",
    82: "relay agent information",
}


def _dhcp_field(buf, start: int, offset: int) -> str:
    relative = offset - start
    for field_offset, name in DHCP_FIXED.items():
        if field_offset <= relative < field_offset + 4:
            return f"DHCP field {name}"
    position = start + 240  # after the fixed part and the magic cookie
    while position < len(buf):
        code = buf[position]
        if code == 0:
            position += 1
            continue
        if code == 255 or position + 1 >= len(buf):
            break
        length = buf[position + 1]
        if position <= offset < position + 2 + length:
            return f"DHCP option {code}" + (
                f" ({DHCP_OPTIONS[code]})" if code in DHCP_OPTIONS else ""
            )
        position += 2 + length
    return "DHCP message"


def _skip_name(buf, position: int, end: int) -> int:
    while position < end:
        length = buf[position]
        if length == 0:
            return position + 1
        if length & 0xC0 == 0xC0:
            return position + 2
        position += 1 + length
    return end


def _dns_part(buf, start: int, end: int, offset: int) -> str:
    end = min(end, len(buf))
    if end - start < 12:
        return "DNS message"
    counts = [_u16(buf, start + 4 + 2 * i) for i in range(4)]
    position = start + 12
    for _ in range(counts[0]):
        after = _skip_name(buf, position, end) + 4
        if position <= offset < after:
            return "DNS question name"
        position = after
    sections = ["answer"] * counts[1] + ["authority"] * counts[2] + ["additional"] * counts[3]
    types = {1: "A", 28: "AAAA", 12: "PTR", 5: "CNAME", 33: "SRV", 16: "TXT", 41: "OPT"}
    for section in sections:
        name_end = _skip_name(buf, position, end)
        if name_end + 10 > end:
            break
        rtype = _u16(buf, name_end)
        rdlength = _u16(buf, name_end + 8)
        after = name_end + 10 + rdlength
        if position <= offset < after:
            part = "name" if offset < name_end else "data"
            return f"DNS {section} {types.get(rtype, f'type {rtype}')} record {part}"
        position = after
    return "DNS message"
