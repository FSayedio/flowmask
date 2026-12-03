"""After writing: search every output for every original client address.

Text forms: the address in any spelling (including inside ``::ffff:``), reverse
lookup names (``…in-addr.arpa``, ``…ip6.arpa``) and the comma form FTP uses
(``10,0,0,5``). Byte forms, in captures: the 4 or 16 address bytes, an IPv4 address in
reverse (little-endian) byte order, as some protocols store it, a reverse
lookup name in DNS wire format, and the XOR-mapped form STUN uses for IPv4.

Device names (when they are replaced) are searched for in the forms
flowmask replaces them in: as text in any letter case, as UTF-16, and
NetBIOS-encoded.

Leftovers are reported by the client's dummy address, or the name's dummy,
never by the real one.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from flowmask.addresses import IPAddress, unmap
from flowmask.captures import chunks
from flowmask.names import NameMasker, NameRef
from flowmask.packets import describe, walk
from flowmask.text import TOKEN

_V4_ANY = re.compile(r"(?=(?<!\d)(\d{1,3}(?:\.\d{1,3}){3})(?!\d))")
_V6_ANY = re.compile(
    r"(?<![0-9A-Fa-f:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:\.\d{1,3}){0,3})"
)
STUN_COOKIE = bytes.fromhex("2112a442")


NAME_FORMS = {
    "plain": "device name as text",
    "NetBIOS-length": "device name as text, cut to 15 characters as NetBIOS does",
    "UTF-16": "device name in UTF-16",
    "NetBIOS-encoded": "device name, NetBIOS-encoded",
}


@dataclass(frozen=True)
class Hit:
    offset: int
    client: IPAddress | NameRef
    form: str


@dataclass(frozen=True)
class Leftover:
    path: Path
    where: str  # "line 3, column 7" or "packet 12, byte 42"
    client: IPAddress | NameRef
    form: str
    context: str = ""  # where in the packet


def _wire_name(labels: Iterable[str]) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in labels)


class Finder:
    def __init__(self, clients: Iterable[IPAddress], names: NameMasker | None = None) -> None:
        self.names = names if names else None
        self.clients = {unmap(c) for c in clients}
        patterns: list[tuple[bytes, IPAddress, str]] = []
        commas = []
        for client in self.clients:
            patterns.append((client.packed, client, f"IPv{client.version} address bytes"))
            if client.version == 4:
                octets = str(client).split(".")
                commas.append(",".join(octets))
                xored = bytes(a ^ b for a, b in zip(client.packed, STUN_COOKIE, strict=True))
                patterns.append((xored, client, "STUN XOR-mapped address bytes"))
                patterns.append(
                    (
                        client.packed[::-1],
                        client,
                        "IPv4 address bytes in reverse (little-endian) order",
                    )
                )
                name = _wire_name([*reversed(octets), "in-addr", "arpa"])
            else:
                nibbles = list(reversed(f"{int(client):032x}"))
                name = _wire_name([*nibbles, "ip6", "arpa"])
            patterns.append((name, client, "reverse lookup name in DNS wire format"))
        self.by_prefix: dict[bytes, list[tuple[bytes, IPAddress, str]]] = {}
        for pattern, client, form in patterns:
            self.by_prefix.setdefault(pattern[:2], []).append((pattern, client, form))
        prefixes = b"|".join(re.escape(p) for p in sorted(self.by_prefix))
        self.prefix_re = re.compile(b"(?=(" + prefixes + b"))", re.S) if prefixes else None
        self.comma_re = (
            re.compile(r"(?<![\d,])(" + "|".join(re.escape(c) for c in commas) + r")(?![\d])")
            if commas
            else None
        )
        self.comma_map = {c: ipaddress.IPv4Address(c.replace(",", ".")) for c in commas}

    def text(self, line: str) -> Iterator[Hit]:
        seen: set[int] = set()
        for match in _V4_ANY.finditer(line):
            try:
                address = ipaddress.IPv4Address(match.group(1))
            except ValueError:
                continue
            if address in self.clients:
                seen.add(match.start(1))
                yield Hit(match.start(1), address, "IPv4 address as text")
        for match in _V6_ANY.finditer(line):
            text = match.group(1)
            while text.endswith(":") and not text.endswith("::"):
                text = text[:-1]
            try:
                address = unmap(ipaddress.IPv6Address(text))
            except ValueError:
                continue
            if address in self.clients and address.version == 6:
                yield Hit(match.start(1), address, "IPv6 address as text")
        for match in TOKEN.finditer(line):
            kind = match.lastgroup
            if kind not in ("rev4", "rev6"):
                continue
            text = match.group(kind)
            try:
                if kind == "rev4":
                    address = ipaddress.IPv4Address(".".join(reversed(text.split(".")[:4])))
                else:
                    nibbles = "".join(reversed(text.split(".")[:32]))
                    address = ipaddress.IPv6Address(int(nibbles, 16))
            except ValueError:
                continue
            if address in self.clients:
                yield Hit(match.start(kind), address, "reverse lookup name as text")
        if self.comma_re is not None:
            for match in self.comma_re.finditer(line):
                yield Hit(match.start(1), self.comma_map[match.group(1)], "comma-separated form")

    def name_text(self, line: str) -> Iterator[Hit]:
        if self.names is not None:
            for offset, ref in self.names.find_text(line):
                yield Hit(offset, ref, NAME_FORMS["plain"])

    def bytes(self, data) -> Iterator[Hit]:
        data = bytes(data)
        if self.names is not None:
            for found in self.names.find(data):
                yield Hit(found.offset, found.ref, NAME_FORMS[found.form])
        if self.prefix_re is None:
            return
        for match in self.prefix_re.finditer(data):
            position = match.start()
            for pattern, client, form in self.by_prefix[match.group(1)]:
                if data.startswith(pattern, position):
                    yield Hit(position, client, form)


def check_text(path: Path, finder: Finder) -> list[Leftover]:
    found = []
    text = path.read_bytes().decode("utf-8", "surrogateescape")
    for number, line in enumerate(text.splitlines(), 1):
        for hit in [*finder.text(line), *finder.name_text(line)]:
            found.append(
                Leftover(path, f"line {number}, column {hit.offset + 1}", hit.client, hit.form)
            )
    return found


def check_capture(path: Path, finder: Finder) -> list[Leftover]:
    found = []
    pcap_records = None
    for chunk in chunks(path):
        if chunk.label == "pcap file header":
            pcap_records = True
            continue
        if chunk.span is not None:
            start, stop = chunk.span
            data = bytes(chunk.raw[start:stop])
            hits = list(finder.bytes(data)) + list(finder.text(data.decode("latin-1")))
            if hits:
                layout = walk(data, chunk.linktype)
                for hit in _unique(hits):
                    found.append(
                        Leftover(
                            path,
                            f"packet {chunk.number}, byte {hit.offset}",
                            hit.client,
                            hit.form,
                            describe(data, layout, hit.offset),
                        )
                    )
            if pcap_records:
                continue  # a pcap record header holds only times and lengths
            outside = [(0, bytes(chunk.raw[:start])), (stop, bytes(chunk.raw[stop:]))]
            where = f"pcapng options of packet {chunk.number}"
        else:
            outside = [(0, bytes(chunk.raw))]
            where = f"pcapng {chunk.label}" if not pcap_records else "pcap file header"
        for base, data in outside:
            if base == 0 and chunk.span is not None:
                continue  # the fixed fields before the packet: interface, times, lengths
            hits = list(finder.bytes(data)) + list(finder.text(data.decode("latin-1")))
            for hit in _unique(hits):
                found.append(
                    Leftover(path, f"{where}, byte {base + hit.offset}", hit.client, hit.form)
                )
    return found


def _unique(hits: list[Hit]) -> list[Hit]:
    seen: set[tuple[int, IPAddress | NameRef]] = set()
    out = []
    for hit in sorted(hits, key=lambda h: h.offset):
        key = (hit.offset, hit.client)
        if key not in seen:
            seen.add(key)
            out.append(hit)
    return out
