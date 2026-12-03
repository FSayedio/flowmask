"""Capture files, classic pcap and pcapng, read as chunks that are written back byte for byte.

A ``Chunk`` is a piece of the file: a header, a packet record or a pcapng
block. Each keeps its exact bytes. Packets are rewritten in place and every
address has the same size before and after, so no length, block size or
timestamp ever changes.
"""

from __future__ import annotations

import ipaddress
import struct
import zlib
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from flowmask import names
from flowmask.addresses import Mapping
from flowmask.packets import (
    LINKTYPE_ETHERNET,
    Slot,
    rewrite,
    walk,
)

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<",  # microseconds, little-endian
    b"\x4d\x3c\xb2\xa1": "<",  # nanoseconds, little-endian
    b"\xa1\xb2\xc3\xd4": ">",
    b"\xa1\xb2\x3c\x4d": ">",
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
BLOCK_NAMES = {
    0x0A0D0D0A: "section header",
    1: "interface description",
    2: "packet (obsolete)",
    3: "simple packet",
    4: "name resolution",
    5: "interface statistics",
    6: "enhanced packet",
    10: "decryption secrets",
}


class CaptureError(Exception):
    """A capture file cannot be read. The message says why."""


def detect(path: Path) -> str:
    """'pcap', 'pcapng' or 'text', from the first bytes of the file."""
    with open(path, "rb") as handle:
        magic = handle.read(4)
    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    return "text"


@dataclass
class Chunk:
    raw: bytearray
    span: tuple[int, int] | None = None  # the packet's bytes within raw
    linktype: int = -1
    fcs: int = 0  # bytes of frame check sequence at the end of the frame, if known
    complete: bool = True  # captured length equals the length on the wire
    number: int = 0  # packet number, counted from 1
    meta: list[Slot] = field(default_factory=list)  # addresses in file metadata
    label: str = ""
    problem: str = ""


# Reading ------------------------------------------------------------------------


def chunks(path: Path) -> Iterator[Chunk]:
    kind = detect(path)
    with open(path, "rb") as handle:
        if kind == "pcap":
            yield from _pcap(handle)
        elif kind == "pcapng":
            yield from _pcapng(handle)
        else:
            raise CaptureError(f"{path} is not a capture file")


def _pcap(handle) -> Iterator[Chunk]:
    header = handle.read(24)
    if len(header) < 24:
        raise CaptureError("the pcap file header is cut short")
    endian = PCAP_MAGICS[header[:4]]
    network = struct.unpack(endian + "I", header[20:24])[0]
    linktype = network & 0xFFFF
    fcs = ((network >> 28) & 0xF) * 2 if network & 0x04000000 else 0
    yield Chunk(bytearray(header), label="pcap file header")
    number = 0
    while True:
        record = handle.read(16)
        if not record:
            return
        if len(record) < 16:
            yield Chunk(
                bytearray(record),
                label="end of file",
                problem="a record header is cut short at the end of the file",
            )
            return
        caplen, wirelen = struct.unpack(endian + "II", record[8:16])
        data = handle.read(caplen)
        number += 1
        problem = ""
        if len(data) < caplen:
            problem = f"packet {number} is cut short at the end of the file"
        raw = bytearray(record + data)
        yield Chunk(
            raw,
            (16, len(raw)),
            linktype,
            fcs,
            caplen == wirelen and not problem,
            number,
            label=f"packet {number}",
            problem=problem,
        )
        if problem:
            return


def _options(raw, start: int, end: int, endian: str) -> Iterator[tuple[int, int, int]]:
    """(code, value offset, value length) for each pcapng option in raw[start:end]."""
    position = start
    while position + 4 <= end:
        code, length = struct.unpack(endian + "HH", raw[position : position + 4])
        if code == 0:
            return
        value = position + 4
        if value + length > end:
            return
        yield code, value, length
        position = value + ((length + 3) & ~3)


def _pcapng(handle) -> Iterator[Chunk]:
    endian = ""
    interfaces: list[tuple[int, int, int]] = []  # (linktype, fcs bytes, snaplen)
    number = 0
    index = 0
    while True:
        head = handle.read(8)
        if not head:
            return
        index += 1
        if len(head) < 8:
            yield Chunk(
                bytearray(head),
                label="end of file",
                problem="a block is cut short at the end of the file",
            )
            return
        if head[:4] == PCAPNG_MAGIC:
            order = handle.read(4)
            if order == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif order == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                rest = handle.read()
                yield Chunk(
                    bytearray(head + order + rest),
                    label=f"block {index}",
                    problem="a section header has an unknown byte order",
                )
                return
            total = struct.unpack(endian + "I", head[4:8])[0]
            rest = handle.read(max(0, total - 12))
            raw = bytearray(head + order + rest)
            interfaces = []
            btype = 0x0A0D0D0A
        else:
            if not endian:
                raise CaptureError("the pcapng file does not start with a section header")
            btype, total = struct.unpack(endian + "II", head)
            if total < 12 or total % 4:
                rest = handle.read()
                yield Chunk(
                    bytearray(head + rest),
                    label=f"block {index}",
                    problem=f"block {index} has an impossible length {total}",
                )
                return
            rest = handle.read(total - 8)
            raw = bytearray(head + rest)
        name = BLOCK_NAMES.get(btype, f"type 0x{btype:08x}")
        label = f"{name} block (block {index})"
        if len(raw) < total:
            yield Chunk(raw, label=label, problem=f"{label} is cut short at the end of the file")
            return
        end = total - 4  # before the trailing length
        if btype == 1 and total >= 20:
            linktype = struct.unpack(endian + "H", raw[8:10])[0]
            snaplen = struct.unpack(endian + "I", raw[12:16])[0]
            fcs = 0
            meta = []
            for code, value, length in _options(raw, 16, end, endian):
                if code == 4 and length >= 8:
                    meta.append(Slot(value, 4, "interface IPv4 address option"))
                elif code == 5 and length >= 17:
                    meta.append(Slot(value, 16, "interface IPv6 address option"))
                elif code == 13 and length >= 1:
                    fcs = raw[value]
            interfaces.append((linktype, fcs, snaplen))
            yield Chunk(raw, linktype=linktype, meta=meta, label=label)
        elif btype in (6, 2) and total >= 32:
            if btype == 6:
                interface = struct.unpack(endian + "I", raw[8:12])[0]
            else:
                interface = struct.unpack(endian + "H", raw[8:10])[0]
            caplen, wirelen = struct.unpack(endian + "II", raw[20:28])
            stop = 28 + min(caplen, end - 28)
            number += 1
            problem = ""
            if interface >= len(interfaces):
                problem = f"packet {number} names interface {interface}, which is not described"
                linktype, fcs = -1, 0
            else:
                linktype, fcs, _ = interfaces[interface]
            yield Chunk(
                raw,
                (28, stop),
                linktype,
                fcs,
                caplen == wirelen,
                number,
                label=f"packet {number}",
                problem=problem,
            )
        elif btype == 3 and total >= 16:
            wirelen = struct.unpack(endian + "I", raw[8:12])[0]
            linktype, fcs, snaplen = interfaces[0] if interfaces else (-1, 0, 0)
            caplen = min(wirelen, end - 12, snaplen or wirelen)
            number += 1
            yield Chunk(
                raw,
                (12, 12 + caplen),
                linktype,
                fcs,
                caplen == wirelen,
                number,
                label=f"packet {number}",
            )
        elif btype == 4:
            meta = []
            position = 8
            while position + 4 <= end:
                rtype, length = struct.unpack(endian + "HH", raw[position : position + 4])
                value = position + 4
                if rtype == 0:
                    position = value
                    break
                if rtype == 1 and length >= 4:
                    meta.append(Slot(value, 4, "name resolution record (IPv4)"))
                elif rtype == 2 and length >= 16:
                    meta.append(Slot(value, 16, "name resolution record (IPv6)"))
                position = value + ((length + 3) & ~3)
            for code, value, length in _options(raw, position, end, endian):
                if code == 3 and length >= 4:
                    meta.append(Slot(value, 4, "name resolution DNS server option"))
                elif code == 4 and length >= 16:
                    meta.append(Slot(value, 16, "name resolution DNS server option"))
            yield Chunk(raw, meta=meta, label=label)
        else:
            yield Chunk(raw, label=label)


# Scanning and masking -----------------------------------------------------------


def _frame(chunk: Chunk) -> tuple[bytearray, bytes, bool]:
    """The packet without its FCS, the FCS, and whether that FCS was correct."""
    assert chunk.span is not None
    data = bytearray(chunk.raw[chunk.span[0] : chunk.span[1]])
    size = chunk.fcs
    if chunk.linktype == LINKTYPE_ETHERNET and size == 4 and chunk.complete and len(data) > 4:
        body, fcs = data[:-4], bytes(data[-4:])
        return body, fcs, zlib.crc32(body).to_bytes(4, "little") == fcs
    return data, b"", False


def scan(path: Path, mapping: Mapping, learn_names: bool = True) -> None:
    for chunk in chunks(path):
        for slot in chunk.meta:
            _observe(chunk.raw, slot, mapping)
        if chunk.span is not None:
            body, _, _ = _frame(chunk)
            layout = walk(body, chunk.linktype)
            for slot in layout.slots:
                _observe(body, slot, mapping)
            if learn_names:
                names.learn(body, layout, mapping.is_client, mapping.observe_name)


def _observe(buf, slot: Slot, mapping: Mapping) -> None:
    packed = bytes(buf[slot.offset : slot.offset + slot.size])
    if len(packed) == slot.size:
        mapping.observe(ipaddress.ip_address(packed))


def replacer(mapping: Mapping) -> Callable[[bytes, int], bytes | None]:
    """Packed address in, dummy bytes out. A cut-off address gets the dummy's first bytes."""

    def replace(packed: bytes, size: int) -> bytes | None:
        if len(packed) == size:
            return mapping.dummy_bytes(packed)
        for real, dummy in mapping.pairs.items():
            if len(real.packed) == size and real.packed.startswith(packed):
                return dummy.packed[: len(packed)]
        return None

    return replace


@dataclass
class CaptureStats:
    packets: int = 0
    packets_changed: int = 0
    replaced: int = 0
    partial: int = 0
    sums_changed: int = 0
    names: int = 0
    fcs_fixed: int = 0
    meta_replaced: int = 0
    meta_names: int = 0
    problems: list[str] = field(default_factory=list)
    notes: Counter = field(default_factory=Counter)


def mask(source: Path, handle, mapping: Mapping, masker=None) -> CaptureStats:
    """Write a masked copy of ``source`` to the open binary file ``handle``.

    ``masker`` (a names.NameMasker) also replaces device names, in packets and
    in pcapng metadata (options, name resolution records).
    """
    stats = CaptureStats()
    replace = replacer(mapping)
    pcapng = detect(source) == "pcapng"
    for chunk in chunks(source):
        if masker and pcapng and not chunk.problem and len(chunk.raw) >= 12:
            if chunk.span is None:
                stats.meta_names += masker.mask_bytes(chunk.raw, 8, len(chunk.raw) - 4)
            else:
                stats.meta_names += masker.mask_bytes(chunk.raw, chunk.span[1], len(chunk.raw) - 4)
        if chunk.problem:
            stats.problems.append(chunk.problem)
        for slot in chunk.meta:
            old = bytes(chunk.raw[slot.offset : slot.offset + slot.size])
            new = replace(old, slot.size)
            if new is not None:
                chunk.raw[slot.offset : slot.offset + slot.size] = new
                stats.meta_replaced += 1
        if chunk.span is not None:
            stats.packets += 1
            body, fcs, fcs_ok = _frame(chunk)
            layout = walk(body, chunk.linktype)
            for note in layout.notes:
                stats.notes[note] += 1
            edits = masker.edits(body) if masker else ()
            result = rewrite(body, layout, replace, edits)
            if result.replaced or result.names:
                stats.packets_changed += 1
                stats.replaced += result.replaced
                stats.names += result.names
                stats.partial += result.partial
                stats.sums_changed += result.sums_changed
                if fcs_ok:
                    fcs = zlib.crc32(body).to_bytes(4, "little")
                    stats.fcs_fixed += 1
                start, stop = chunk.span
                chunk.raw[start:stop] = body + fcs
        handle.write(chunk.raw)
    return stats
