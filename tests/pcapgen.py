"""Writes small capture files packet by packet, for testing flowmask.

No real traffic is involved: every address is from the ranges reserved for
documentation (192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 from RFC 5737,
2001:db8::/32 from RFC 3849) and every name ends in .example (RFC 2606). The
tests treat 192.0.2.0/24 and 2001:db8:1::/48 as the client ranges
(``--client-net``), since the default private ranges must not appear in
test captures. Checksums are computed correctly unless a test breaks them on
purpose.

Run directly to write the standard pair:  python tests/pcapgen.py OUT_DIR
"""

from __future__ import annotations

import ipaddress
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

from checksums import internet_checksum

CLIENT_NETS = ["192.0.2.0/24", "2001:db8:1::/48"]
CLIENT = "192.0.2.10"
CLIENT2 = "192.0.2.11"
ROUTER = "192.0.2.1"
CLIENT6 = "2001:db8:1::10"
SERVER = "198.51.100.20"
SERVER2 = "203.0.113.5"
SERVER6 = "2001:db8:ffff::20"
T0 = 1767225600.0  # 2026-01-01 00:00:00 UTC

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
MAC_CLIENT = bytes.fromhex("020000000010")
MAC_ROUTER = bytes.fromhex("020000000001")
BROADCAST = b"\xff" * 6


def a4(text: str) -> bytes:
    return ipaddress.IPv4Address(text).packed


def a6(text: str) -> bytes:
    return ipaddress.IPv6Address(text).packed


def addr(text: str) -> bytes:
    return ipaddress.ip_address(text).packed


# Network and transport layers ---------------------------------------------------


def ipv4(
    src,
    dst,
    proto,
    payload,
    *,
    ident=1,
    frag=0x4000,
    ttl=64,
    options=b"",
    total=None,
    ihl=None,
    csum=None,
) -> bytes:
    header_len = 20 + len(options)
    words = ihl if ihl is not None else header_len // 4
    length = total if total is not None else header_len + len(payload)
    header = (
        struct.pack(
            "!BBHHHBBH4s4s", 0x40 | words, 0, length, ident, frag, ttl, proto, 0, a4(src), a4(dst)
        )
        + options
    )
    value = internet_checksum(header) if csum is None else csum
    return header[:10] + struct.pack("!H", value) + header[12:] + payload


def ipv6(src, dst, next_header, payload, *, ext=b"", hop_limit=64) -> bytes:
    body = ext + payload
    return (
        struct.pack("!IHBB16s16s", 0x60000000, len(body), next_header, hop_limit, a6(src), a6(dst))
        + body
    )


def _pseudo(src, dst, proto, length) -> bytes:
    if ":" in src:
        return a6(src) + a6(dst) + struct.pack("!IxxxB", length, proto)
    return a4(src) + a4(dst) + struct.pack("!BBH", 0, proto, length)


def tcp(src, dst, sport, dport, payload=b"", flags=ACK, seq=1, ack=1, csum=None) -> bytes:
    header = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    segment = header + payload
    value = internet_checksum(_pseudo(src, dst, 6, len(segment)) + segment)
    if csum is not None:
        value = csum
    return segment[:16] + struct.pack("!H", value) + segment[18:]


def udp(src, dst, sport, dport, payload=b"", zero=False, csum=None) -> bytes:
    datagram = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    value = 0 if zero else internet_checksum(_pseudo(src, dst, 17, len(datagram)) + datagram)
    if value == 0 and not zero:
        value = 0xFFFF
    if csum is not None:
        value = csum
    return datagram[:6] + struct.pack("!H", value) + datagram[8:]


def icmp(kind, code, rest: bytes, payload=b"") -> bytes:
    message = struct.pack("!BBH", kind, code, 0) + rest + payload
    return message[:2] + struct.pack("!H", internet_checksum(message)) + message[4:]


def icmp6(src, dst, kind, code, body: bytes) -> bytes:
    message = struct.pack("!BBH", kind, code, 0) + body
    value = internet_checksum(_pseudo(src, dst, 58, len(message)) + message)
    return message[:2] + struct.pack("!H", value) + message[4:]


def arp(op, sha, spa, tha, tpa) -> bytes:
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, op, sha, a4(spa), tha, a4(tpa))


# Link layers --------------------------------------------------------------------


def ethernet(payload, ethertype=0x0800, vlans=(), src=MAC_CLIENT, dst=MAC_ROUTER) -> bytes:
    """vlans: (TPID, TCI) pairs, outermost first, such as ((0x88A8, 100), (0x8100, 10))."""
    header = dst + src + b"".join(struct.pack("!HH", tpid, tci) for tpid, tci in vlans)
    return header + struct.pack("!H", ethertype) + payload


def sll(payload, proto=0x0800) -> bytes:
    return struct.pack("!HHH8sH", 0, 1, 6, MAC_CLIENT + b"\0\0", proto) + payload


def sll2(payload, proto=0x0800) -> bytes:
    return struct.pack("!HHIHBB8s", proto, 0, 2, 1, 0, 6, MAC_CLIENT + b"\0\0") + payload


def null_header(payload, family=2, endian="<") -> bytes:
    return struct.pack(endian + "I", family) + payload


# Application payloads -----------------------------------------------------------


def dhcp_ack(client_mac: bytes, yiaddr: str, server: str) -> bytes:
    fixed = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        2,
        1,
        6,
        0,
        0x12345678,
        0,
        0,
        b"\0" * 4,
        a4(yiaddr),
        a4(server),
        b"\0" * 4,
        client_mac + b"\0" * 10,
        b"",
        b"",
    )
    options = b"\x63\x82\x53\x63" + bytes([53, 1, 5]) + bytes([54, 4]) + a4(server) + b"\xff"
    return fixed + options


def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def dns_query(name: str, qtype=1, txid=0x1234) -> bytes:
    return (
        struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
        + dns_name(name)
        + struct.pack("!HH", qtype, 1)
    )


def dns_answer_a(name: str, address: str, txid=0x1234) -> bytes:
    question = dns_name(name) + struct.pack("!HH", 1, 1)
    answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 120, 4) + a4(address)
    return struct.pack("!HHHHHH", txid, 0x8400, 1, 1, 0, 0) + question + answer


def _record(name: str, rtype: int, rdata: bytes, klass=0x8001) -> bytes:
    return dns_name(name) + struct.pack("!HHIH", rtype, klass, 120, len(rdata)) + rdata


def mdns_announce(host: str, address: str, instance: str | None = None, service="_smb._tcp"):
    """An mDNS response a device sends about itself: A record, and optionally a service."""
    records = [_record(f"{host}.local", 1 if "." in address else 28, addr(address))]
    if instance:
        full = f"{instance}.{service}.local"
        records.append(_record(f"{service}.local", 12, dns_name(full), klass=1))
        records.append(
            _record(full, 33, struct.pack("!HHH", 0, 0, 445) + dns_name(f"{host}.local"))
        )
        records.append(_record(full, 16, b"\x00"))
    header = struct.pack("!HHHHHH", 0, 0x8400, 0, len(records), 0, 0)
    return header + b"".join(records)


def dhcp_request(client_mac: bytes, hostname: str, fqdn: str | None = None) -> bytes:
    fixed = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        1,
        1,
        6,
        0,
        0x2468ACE0,
        0,
        0,
        b"\0" * 4,
        b"\0" * 4,
        b"\0" * 4,
        b"\0" * 4,
        client_mac + b"\0" * 10,
        b"",
        b"",
    )
    options = b"\x63\x82\x53\x63" + bytes([53, 1, 3])
    options += bytes([12, len(hostname)]) + hostname.encode()
    if fqdn:
        options += bytes([81, 3 + len(fqdn), 0, 0, 0]) + fqdn.encode()
    return fixed + options + b"\xff"


def netbios_name(name: str, suffix: int = 0x00) -> bytes:
    raw = name.upper().encode().ljust(15, b" ") + bytes([suffix])
    encoded = b"".join(bytes((0x41 + (c >> 4), 0x41 + (c & 0x0F))) for c in raw)
    return b"\x20" + encoded + b"\x00"


def nbns_register(name: str, address: str, group: bool = False) -> bytes:
    header = struct.pack("!HHHHHH", 0x5151, 0x2910, 1, 0, 0, 1)
    question = netbios_name(name) + struct.pack("!HH", 0x20, 1)
    flags = 0x8000 if group else 0x0000
    extra = struct.pack("!HHHIH", 0xC00C, 0x20, 1, 300000, 6) + struct.pack("!H", flags)
    return header + question + extra + a4(address)


def nbdgm(source: str, address: str, payload: bytes = b"") -> bytes:
    """A NetBIOS direct-group datagram from ``source`` (RFC 1002 section 4.4.2)."""
    body = netbios_name(source[:15]) + netbios_name("labgroup", 0x1D) + payload
    return struct.pack("!BBH4sHHH", 0x11, 0x02, 0x7777, a4(address), 138, len(body), 0) + body


def ptr_name(address: str) -> str:
    return ".".join(reversed(address.split("."))) + ".in-addr.arpa"


# Writing ------------------------------------------------------------------------


@dataclass
class Packet:
    when: float
    frame: bytes
    caplen: int | None = None  # cut the frame to this many bytes
    wirelen: int | None = None  # claim this length on the wire
    linktype: int = 1
    comment: str = ""


@dataclass
class Capture:
    packets: list[Packet] = field(default_factory=list)
    linktype: int = 1

    def add(self, frame: bytes, when: float | None = None, **extra) -> Packet:
        if when is None:
            when = T0 + len(self.packets) * 0.01
        packet = Packet(when, frame, linktype=extra.pop("linktype", self.linktype), **extra)
        self.packets.append(packet)
        return packet

    def write_pcap(
        self, path: Path, endian="<", nanos=False, snaplen=65535, fcs_words=0, tail=b""
    ) -> Path:
        magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
        network = self.linktype
        if fcs_words:
            network |= 0x04000000 | (fcs_words << 28)
        out = [struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, snaplen, network)]
        for packet in self.packets:
            data = packet.frame[: packet.caplen] if packet.caplen is not None else packet.frame
            wire = packet.wirelen if packet.wirelen is not None else len(packet.frame)
            seconds = int(packet.when)
            fraction = round((packet.when - seconds) * (1e9 if nanos else 1e6))
            out.append(struct.pack(endian + "IIII", seconds, fraction, len(data), wire) + data)
        path.write_bytes(b"".join(out) + tail)
        return path

    def write_pcapng(
        self,
        path: Path,
        endian="<",
        interface_v4: str | None = None,
        names: dict[str, str] | None = None,
        simple: bool = False,
    ) -> Path:
        e = endian
        out = []

        def block(btype: int, body: bytes) -> bytes:
            body += b"\0" * (-len(body) % 4)
            total = len(body) + 12
            return struct.pack(e + "II", btype, total) + body + struct.pack(e + "I", total)

        def option(code: int, value: bytes) -> bytes:
            return struct.pack(e + "HH", code, len(value)) + value + b"\0" * (-len(value) % 4)

        out.append(block(0x0A0D0D0A, struct.pack(e + "IHHq", 0x1A2B3C4D, 1, 0, -1)))
        linktypes = sorted({p.linktype for p in self.packets} or {self.linktype})
        index = {lt: i for i, lt in enumerate(linktypes)}
        for lt in linktypes:
            options = option(2, b"eth0")
            if interface_v4:
                options += option(4, a4(interface_v4) + a4("255.255.255.0"))
            options += struct.pack(e + "HH", 0, 0)
            out.append(block(1, struct.pack(e + "HHI", lt, 0, 0) + options))
        if names:
            records = b""
            for address, name in names.items():
                value = addr(address) + name.encode() + b"\0"
                rtype = 2 if ":" in address else 1
                records += struct.pack(e + "HH", rtype, len(value)) + value
                records += b"\0" * (-len(value) % 4)
            records += struct.pack(e + "HH", 0, 0)
            out.append(block(4, records))
        for packet in self.packets:
            data = packet.frame[: packet.caplen] if packet.caplen is not None else packet.frame
            wire = packet.wirelen if packet.wirelen is not None else len(packet.frame)
            if simple:
                out.append(block(3, struct.pack(e + "I", wire) + data))
                continue
            stamp = int(packet.when * 1e6)
            body = (
                struct.pack(
                    e + "IIIII",
                    index[packet.linktype],
                    stamp >> 32,
                    stamp & 0xFFFFFFFF,
                    len(data),
                    wire,
                )
                + data
            )
            body += b"\0" * (-len(body) % 4)
            if packet.comment:
                body += option(1, packet.comment.encode()) + struct.pack(e + "HH", 0, 0)
            out.append(block(6, body))
        path.write_bytes(b"".join(out))
        return path


def standard_pair(folder: Path, name: str = "phone") -> tuple[Path, Path]:
    """A text log and a capture of the same flows, as opticflow -log writes them."""
    cap = Capture()
    c, s = CLIENT, SERVER
    cap.add(ethernet(ipv4(c, ROUTER, 17, udp(c, ROUTER, 51000, 53, dns_query("www.example")))))
    cap.add(
        ethernet(ipv4(ROUTER, c, 17, udp(ROUTER, c, 53, 51000, dns_answer_a("www.example", s))))
    )
    cap.add(ethernet(ipv4(c, s, 6, tcp(c, s, 51001, 443, flags=SYN))))
    cap.add(ethernet(ipv4(s, c, 6, tcp(s, c, 443, 51001, flags=SYN | ACK))))
    cap.add(ethernet(ipv4(c, s, 6, tcp(c, s, 51001, 443, b"\x16\x03\x01" + b"\0" * 40))))
    cap.add(ethernet(ipv4(c, SERVER2, 17, udp(c, SERVER2, 50444, 443, b"\xc0" + b"\0" * 30))))
    pcap = cap.write_pcap(folder / f"{name}.pcap")
    log = folder / f"{name}.txt"
    log.write_text(
        f"opticflow 0.1.1 · device {c} · from /run/flowspool/snapshots.sock\n"
        f"saving {name}.txt and {name}.pcap (dumpcap on lima0, host {c})\n"
        f"╭─ 00:00:10 · {c} · 3 of 3 flows · 3 new ──────────────────────────────╮\n"
        "   AGE │ CLIENT IP      PORT │ SERVER IP        PORT │ L4  APPLICATION │ DOMAIN\n"
        " ──────┼─────────────────────┼───────────────────────┼─────────────────┼────────────\n"
        f"     9 │ {c}    51000 │ {ROUTER}          53 │ UDP DNS         │ www.example\n"
        f"     8 │ {c}    51001 │ {s}     443 │ TCP TLS         │ www.example\n"
        f"     4 │ {c}    50444 │ {SERVER2}       443 │ UDP QUIC        │\n",
        encoding="utf-8",
    )
    return log, pcap


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: pcapgen.py OUT_DIR")
    for path in standard_pair(Path(sys.argv[1])):
        print(path)
