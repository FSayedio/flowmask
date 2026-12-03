"""Device names: the names client devices give themselves, found and replaced.

Where names are learned (from packets only):

- mDNS and LLMNR: the owner of an A or AAAA record whose address is a client
  (``Johns-iPhone.local``), the target of a PTR record for a client's reverse
  name, and, in messages a client sends, service instance names
  (``John's MacBook._airplay._tcp.local``) and SRV targets.
- DHCP: host name (option 12) and client FQDN (option 81) in client requests;
  DHCPv6 client FQDN (option 39).
- NetBIOS: unique names a client registers or announces (name service), and
  the source name of datagrams a client sends (datagram service).

Names given with ``--device-name`` are added to those. Names learned from
packets that are shorter than ``MIN_LEARNED`` bytes, all digits, or factory
defaults that identify no one (``GENERIC``) are skipped.

Replacement keeps lengths: each name has a dummy of exactly the same length
(``device1xxxx``...), written wherever the name appears, in any letter case,
even inside a longer word: as plain text, as UTF-16 (as Windows writes
names), and in NetBIOS's first-level encoding. A name longer than 15
characters is also replaced in the 15-character form NetBIOS cuts it to. There is no word-boundary
rule: in binary data the byte after a name is often a letter by chance (a
DHCP option code, a length), and a rule that skipped those would leave the
name, and let verification miss it too.
"""

from __future__ import annotations

import contextlib
import ipaddress
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

MIN_LEARNED = 4  # bytes; shorter names would match by chance in binary payloads
MIN_GIVEN = 2
GENERIC = frozenset(
    {b"localhost", b"iphone", b"ipad", b"android", b"raspberrypi", b"workgroup", b"unknown"}
)
NETBIOS_SUFFIXES = {0x00, 0x20}  # workstation, file server


@dataclass(frozen=True)
class NameRef:
    """A device name in a report: shown by its dummy, never by itself."""

    index: int  # 1-based, order of first appearance
    real: bytes


def _base36(value: int) -> str:
    digits = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while True:
        value, rest = divmod(value, 36)
        out = digits[rest] + out
        if not value:
            return out


def dummy_name(index: int, length: int) -> str:
    """The dummy for name number ``index``, exactly ``length`` characters long."""
    for base in (f"device{index}", f"dev{index}", f"d{index}", f"d{_base36(index)}"):
        if len(base) <= length:
            return base + "x" * (length - len(base))
    return _base36(index)[-length:].rjust(length, "x")


def netbios_encode(name: bytes) -> bytes:
    """NetBIOS first-level encoding of the characters given (RFC 1001, section 14.1)."""
    out = bytearray()
    for byte in name.upper():
        out += bytes((0x41 + (byte >> 4), 0x41 + (byte & 0x0F)))
    return bytes(out)


def _same_case(original, dummy):
    return dummy.upper() if original.isupper() else dummy


# Searching and replacing ---------------------------------------------------------


@dataclass(frozen=True)
class Found:
    offset: int
    end: int
    ref: NameRef
    form: str  # "plain", "NetBIOS-length", "UTF-16", "NetBIOS-encoded"


class NameMasker:
    """Finds device names in bytes or text, and gives their same-length dummies."""

    def __init__(self, names: Iterable[tuple[bytes, int]]) -> None:
        self.refs: list[NameRef] = [NameRef(index, real) for real, index in names]
        plain: dict[bytes, NameRef] = {}
        other: dict[bytes, tuple[NameRef, str]] = {}
        text: dict[str, NameRef] = {}
        # Where two names share a form (a 15-character name and a longer one
        # NetBIOS cuts to it), the earlier name keeps it, in every form.
        for ref in sorted(self.refs, key=lambda r: r.index):
            plain.setdefault(ref.real.lower(), ref)
            text.setdefault(ref.real.decode("utf-8", "surrogateescape").lower(), ref)
            with contextlib.suppress(UnicodeDecodeError):
                utf16 = ref.real.decode("utf-8").encode("utf-16-le").lower()
                other.setdefault(utf16, (ref, "UTF-16"))
            if ref.real.isascii():
                other.setdefault(netbios_encode(ref.real[:15]).lower(), (ref, "NetBIOS-encoded"))
                if len(ref.real) > 15:  # as NetBIOS cuts it
                    other.setdefault(ref.real[:15].lower(), (ref, "NetBIOS-length"))
                    text.setdefault(ref.real[:15].decode().lower(), ref)
        for key in plain:  # an exact name wins over another name's cut form
            if key in other and other[key][1] == "NetBIOS-length":
                del other[key]
        self._plain, self._other, self._text = plain, other, text
        self._plain_re = self._compile(plain)
        self._other_re = self._compile(other)
        self._text_re = self._compile(text)

    @staticmethod
    def _compile(table):
        """One pattern for all names, longest first, so a longer name wins."""
        if not table:
            return None
        keys = sorted(table, key=len, reverse=True)
        if isinstance(keys[0], bytes):
            return re.compile(b"(" + b"|".join(map(re.escape, keys)) + b")", re.I | re.S)
        return re.compile("(" + "|".join(map(re.escape, keys)) + ")", re.I)

    def __bool__(self) -> bool:
        return bool(self.refs)

    # bytes ---------------------------------------------------------------

    def find(self, data) -> list[Found]:
        """Every place a name appears in ``data``, without overlaps, in order."""
        data = bytes(data)
        hits: list[Found] = []
        if self._plain_re is not None:
            for match in self._plain_re.finditer(data):
                ref = self._plain.get(match.group(1).lower())
                if ref is not None:
                    hits.append(Found(match.start(1), match.end(1), ref, "plain"))
        if self._other_re is not None:
            for match in self._other_re.finditer(data):
                entry = self._other.get(match.group(1).lower())
                if entry is not None:
                    hits.append(Found(match.start(1), match.end(1), entry[0], entry[1]))
        hits.sort(key=lambda h: (h.offset, -(h.end - h.offset), h.form != "plain"))
        out: list[Found] = []
        for hit in hits:
            if out and hit.offset < out[-1].end:
                continue
            out.append(hit)
        return out

    def replacement(self, data, hit: Found) -> bytes:
        """The dummy bytes for one place, same length and the same letter case."""
        old = bytes(data[hit.offset : hit.end])
        if hit.form == "plain":
            return _same_case(old, dummy_name(hit.ref.index, len(old)).encode())
        if hit.form == "NetBIOS-length":
            return _same_case(old, self.full_dummy(hit.ref)[:15].encode())
        if hit.form == "UTF-16":
            chars = old.decode("utf-16-le", "replace")
            return _same_case(chars, dummy_name(hit.ref.index, len(old) // 2)).encode("utf-16-le")
        return netbios_encode(self.full_dummy(hit.ref)[: len(old) // 2].encode())

    @staticmethod
    def full_dummy(ref: NameRef) -> str:
        return dummy_name(ref.index, len(ref.real))

    def edits(self, data) -> list[tuple[int, bytes]]:
        return [(hit.offset, self.replacement(data, hit)) for hit in self.find(data)]

    def mask_bytes(self, data: bytearray, start: int = 0, end: int | None = None) -> int:
        """Replace names in ``data[start:end]`` in place; returns how many."""
        end = len(data) if end is None else end
        piece = bytes(data[start:end])
        edits = self.edits(piece)
        for offset, new in edits:
            data[start + offset : start + offset + len(new)] = new
        return len(edits)

    # text ----------------------------------------------------------------

    def find_text(self, text: str) -> Iterator[tuple[int, NameRef]]:
        if self._text_re is None:
            return
        for match in self._text_re.finditer(text):
            ref = self._lookup_text(match.group(1))
            if ref is not None:
                yield match.start(1), ref

    def _lookup_text(self, found: str) -> NameRef | None:
        ref = self._text.get(found.lower())
        if ref is None:  # case folding that lower() does not mirror
            for key, candidate in self._text.items():
                if re.fullmatch(re.escape(key), found, re.IGNORECASE):
                    return candidate
        return ref

    def mask_text(self, text: str) -> tuple[str, int]:
        """Replace names in text; same character length, so tables stay aligned."""
        if self._text_re is None:
            return text, 0
        count = 0

        def swap(match: re.Match) -> str:
            nonlocal count
            ref = self._lookup_text(match.group(1))
            if ref is None:
                return match.group(0)
            count += 1
            found = match.group(1)
            if len(found) == 15 and len(ref.real) > 15 and found.lower() != ref.real.lower():
                return _same_case(found, self.full_dummy(ref)[:15])
            return _same_case(found, dummy_name(ref.index, len(found)))

        return self._text_re.sub(swap, text), count


# Learning names from packets -----------------------------------------------------


def _u16(buf, offset: int) -> int:
    return (buf[offset] << 8) | buf[offset + 1]


def read_name(buf, message: int, position: int, end: int) -> tuple[list[bytes], int]:
    """DNS name at ``position`` (compression relative to ``message``): labels, and
    the position after the name where it was written."""
    labels: list[bytes] = []
    after = -1
    jumps = 0
    while position < end:
        length = buf[position]
        if length == 0:
            position += 1
            break
        if length & 0xC0 == 0xC0:
            if position + 1 >= end or jumps > 32:
                return labels, end
            if after < 0:
                after = position + 2
            position = message + (((length & 0x3F) << 8) | buf[position + 1])
            jumps += 1
            continue
        if length & 0xC0:
            return labels, end
        labels.append(bytes(buf[position + 1 : min(end, position + 1 + length)]))
        position += 1 + length
    return labels, (after if after >= 0 else position)


def _reverse_address(labels: list[bytes]):
    lower = [label.lower() for label in labels]
    try:
        if lower[-2:] == [b"in-addr", b"arpa"] and len(labels) == 6:
            return ipaddress.IPv4Address(b".".join(reversed(labels[:4])).decode())
        if lower[-2:] == [b"ip6", b"arpa"] and len(labels) == 34:
            return ipaddress.IPv6Address(int(b"".join(reversed(labels[:32])).decode(), 16))
    except (ValueError, UnicodeDecodeError):
        return None
    return None


def _host_label(labels: list[bytes]) -> bytes | None:
    """The device part of a host name: ``x`` of ``x.local``, or a single label (LLMNR)."""
    if len(labels) == 2 and labels[1].lower() == b"local":
        return labels[0]
    if len(labels) == 1:
        return labels[0]
    return None


def _instance(labels: list[bytes]) -> bytes | None:
    """``Instance`` of ``Instance._service._proto.local``."""
    if len(labels) >= 4 and not labels[0].startswith(b"_") and labels[1].startswith(b"_"):
        return labels[0]
    return None


def _dns(buf, start: int, end: int, is_client, sender_is_client: bool, found) -> None:
    if end - start < 12:
        return
    counts = [_u16(buf, start + 4 + 2 * i) for i in range(4)]
    position = start + 12
    for _ in range(counts[0]):
        _, position = read_name(buf, start, position, end)
        position += 4
    for _ in range(counts[1] + counts[2] + counts[3]):
        if position >= end:
            return
        owner, position = read_name(buf, start, position, end)
        if position + 10 > end:
            return
        rtype, rdlength = _u16(buf, position), _u16(buf, position + 8)
        rdata = position + 10
        position = rdata + rdlength
        if position > end:
            return
        if rtype in (1, 28) and rdlength in (4, 16):
            if is_client(ipaddress.ip_address(bytes(buf[rdata:position]))):
                found(_host_label(owner))
        elif rtype == 12:
            target, _ = read_name(buf, start, rdata, position)
            address = _reverse_address(owner)
            if address is not None:
                if is_client(address):
                    found(_host_label(target))
            elif sender_is_client:
                found(_instance(target))
        elif rtype == 33 and sender_is_client and rdlength > 6:
            found(_instance(owner))
            target, _ = read_name(buf, start, rdata + 6, position)
            found(_host_label(target))
        elif sender_is_client:
            found(_instance(owner))


def _first_label(value: bytes, wire: bool) -> bytes | None:
    if wire:
        labels, _ = read_name(value, 0, 0, len(value))
        return labels[0] if labels else None
    return value.split(b".")[0] if value else None


def _dhcp(buf, start: int, end: int, found) -> None:
    if (
        end - start < 240
        or buf[start] != 1
        or bytes(buf[start + 236 : start + 240]) != (b"\x63\x82\x53\x63")
    ):
        return
    position = start + 240
    while position + 2 <= end:
        code = buf[position]
        if code == 0:
            position += 1
            continue
        if code == 255:
            return
        length = buf[position + 1]
        value = bytes(buf[position + 2 : min(end, position + 2 + length)])
        if code == 12:
            found(value.rstrip(b"\0"))
        elif code == 81 and len(value) > 3:
            found(_first_label(value[3:].rstrip(b"\0"), wire=bool(value[0] & 0x04)))
        position += 2 + length


def _dhcp6(buf, start: int, end: int, found) -> None:
    position = start + 4
    while position + 4 <= end:
        code, length = _u16(buf, position), _u16(buf, position + 2)
        value = bytes(buf[position + 4 : min(end, position + 4 + length)])
        if code == 39 and len(value) > 1:
            found(_first_label(value[1:], wire=True))
        position += 4 + length


def netbios_decode(encoded: bytes) -> tuple[bytes, int] | None:
    if len(encoded) != 32 or any(not 0x41 <= b <= 0x50 for b in encoded):
        return None
    raw = bytes(((encoded[i] - 0x41) << 4) | (encoded[i + 1] - 0x41) for i in range(0, 32, 2))
    return raw[:15].rstrip(b" \0"), raw[15]


def _nbns(buf, start: int, end: int, sender_is_client: bool, found) -> None:
    if not sender_is_client or end - start < 12 + 34:
        return
    flags = _u16(buf, start + 2)
    response, opcode = flags >> 15, (flags >> 11) & 0x0F
    registers = (not response and opcode in (5, 8, 9)) or (response and opcode == 0)
    if not registers or buf[start + 12] != 32:
        return
    decoded = netbios_decode(bytes(buf[start + 13 : start + 45]))
    if decoded is None or decoded[1] not in NETBIOS_SUFFIXES:
        return
    # The record's NB_FLAGS: skip group names (workgroups and domains).
    if response:  # the answer record's name was the one decoded
        flags_at = start + 12 + 34 + 10
    else:  # question, then the additional record (usually a pointer to it)
        position = start + 12 + 34 + 4
        position += 2 if position < end and buf[position] & 0xC0 == 0xC0 else 34
        flags_at = position + 10
    if flags_at + 2 <= end and buf[flags_at] & 0x80:
        return
    found(decoded[0])


def _nbdgm(buf, start: int, end: int, sender_is_client: bool, found) -> None:
    """NetBIOS datagram (RFC 1002 section 4.4): the source name follows a 14-byte header."""
    if not sender_is_client or end - start < 14 + 34 or buf[start] not in (0x10, 0x11, 0x12):
        return
    if buf[start + 14] != 32:
        return
    decoded = netbios_decode(bytes(buf[start + 15 : start + 47]))
    if decoded is not None and decoded[1] in NETBIOS_SUFFIXES:
        found(decoded[0])


def learn(buf, layout, is_client, found) -> None:
    """Pass each device name a packet reveals to ``found(name)``."""
    sender_is_client = False
    for slot in layout.slots:
        if slot.where in ("IPv4 source", "IPv6 source") and slot.offset + slot.size <= len(buf):
            address = ipaddress.ip_address(bytes(buf[slot.offset : slot.offset + slot.size]))
            sender_is_client = is_client(address)
    for region in layout.regions:
        if not region.app or not region.label.startswith("UDP "):
            continue
        start, end = region.start, min(region.end, len(buf))
        if start < 8:
            continue
        sport, dport = _u16(buf, start - 8), _u16(buf, start - 6)
        try:
            if region.app in ("mDNS", "LLMNR"):
                _dns(buf, start, end, is_client, sender_is_client, found)
            elif region.app == "DHCP" and sport == 68 and dport == 67:
                _dhcp(buf, start, end, found)
            elif region.app == "DHCPv6" and sport == 546:
                _dhcp6(buf, start, end, found)
            elif region.app == "NetBIOS name service":
                _nbns(buf, start, end, sender_is_client, found)
            elif region.app == "NetBIOS datagram":
                _nbdgm(buf, start, end, sender_is_client, found)
        except (IndexError, ValueError):
            continue


def acceptable(name: bytes | None, given: bool = False) -> bool:
    if not name:
        return False
    if given:
        return len(name) >= MIN_GIVEN
    return len(name) >= MIN_LEARNED and not name.isdigit() and name.lower() not in GENERIC
