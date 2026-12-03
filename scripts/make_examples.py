"""Render the README's before-and-after pictures from flowmask's own output.

    python scripts/make_examples.py docs/screenshots

For each kind of thing flowmask replaces, a small example is written packet by
packet with the test generator (tests/pcapgen.py): private client addresses,
addresses reserved for documentation for servers, and made-up device names.
flowmask is run on it exactly as from the command line, and the original and
the masked bytes are drawn one above the other: the decoded fields first, then
the bytes, with every changed byte highlighted. Nothing here comes from real
traffic, and running the script again gives the same files (a test checks
that the committed pictures are up to date).
"""

from __future__ import annotations

import contextlib
import html
import io
import ipaddress
import os
import re
import struct
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from difflib import SequenceMatcher
from pathlib import Path

HERE = Path(__file__).resolve().parent
for folder in (HERE.parent / "src", HERE.parent / "tests"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import pcapgen  # noqa: E402
from pcapgen import (  # noqa: E402
    Capture,
    arp,
    dhcp_request,
    dns_query,
    ethernet,
    icmp,
    icmp6,
    ipv4,
    ipv6,
    mdns_announce,
    nbns_register,
    tcp,
    udp,
)

from flowmask import cli, names  # noqa: E402

CLIENT = "192.168.1.23"
ROUTER = "192.168.1.1"
CLIENT6 = "fd00::23"
LINK6 = "fe80::23"
SERVER = "203.0.113.5"
SERVER6 = "2001:db8:ffff::53"
HOST = "lab-laptop"
INSTANCE = "Lab Laptop"
MAC = pcapgen.MAC_CLIENT

Segment = tuple[str, str]
Line = list[Segment]
COLOURS = {
    "plain": ("#d3d1c7", False),
    "head": ("#ffffff", True),
    "dim": ("#7a7974", False),
    "old": ("#f0997b", True),
    "new": ("#97c459", True),
    "kept": ("#85b7eb", False),
    "note": ("#fac775", False),
}
_ROLE_CLASS = {role: f"c{number}" for number, role in enumerate(COLOURS)}
CHAR_WIDTH, LINE_HEIGHT, FONT_SIZE, PAD, TOP = 7.8, 18.0, 13, 18, 40
FONT = "SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono','Liberation Mono',monospace"
LABEL = 30  # width of the field-name column


# --- Running flowmask ----------------------------------------------------------------


@contextlib.contextmanager
def _inside(folder: Path):
    previous = Path.cwd()
    os.chdir(folder)
    try:
        yield
    finally:
        os.chdir(previous)


def run_flowmask(files: dict[str, bytes], *options: str) -> tuple[dict[str, bytes], str]:
    """Write the files, run flowmask on them, return the masked files and the report."""
    with tempfile.TemporaryDirectory(prefix="flowmask-examples-") as temp:
        folder = Path(temp)
        for name, data in files.items():
            (folder / name).write_bytes(data)
        out = io.StringIO()
        with _inside(folder):
            arguments = cli.build_parser().parse_args([*options, *files])
            cli.run(arguments, out, io.StringIO())
            masked = {name: Path(cli.output_path(Path(name), None)).read_bytes() for name in files}
    return masked, out.getvalue()


def one_packet(frame: bytes, *options: str) -> tuple[bytes, bytes, str]:
    cap = Capture()
    cap.add(frame)
    with tempfile.TemporaryDirectory() as temp:
        data = cap.write_pcap(Path(temp) / "x.pcap").read_bytes()
    masked, report = run_flowmask({"example.pcap": data}, "--allow-leftovers", *options)
    after = masked["example.pcap"]
    return data[40:], after[40:], report  # the packet, after the file and record headers


# --- Fields ----------------------------------------------------------------------------


@dataclass
class Field:
    label: str
    read: Callable[[bytes], str]
    note: str = ""  # said after the value in the "after" panel


def address(offset: int, size: int) -> Callable[[bytes], str]:
    return lambda b: str(ipaddress.ip_address(b[offset : offset + size]))


def hex16(offset: int) -> Callable[[bytes], str]:
    return lambda b: f"0x{struct.unpack('!H', b[offset : offset + 2])[0]:04x}"


def mac(offset: int) -> Callable[[bytes], str]:
    return lambda b: ":".join(f"{x:02x}" for x in b[offset : offset + 6])


def port(offset: int) -> Callable[[bytes], str]:
    return lambda b: str(struct.unpack("!H", b[offset : offset + 2])[0])


def text(offset: int, size: int) -> Callable[[bytes], str]:
    return lambda b: b[offset : offset + size].decode("latin-1")


def netbios(offset: int) -> Callable[[bytes], str]:
    def read(b: bytes) -> str:
        decoded = names.netbios_decode(b[offset : offset + 32])
        shown = decoded[0].decode() if decoded else "?"
        return f"{b[offset : offset + 12].decode()}… ({shown})"

    return read


# --- Drawing ---------------------------------------------------------------------------


def field_lines(fields: list[Field], before: bytes, after: bytes) -> tuple[list[Line], list[Line]]:
    top, bottom = [], []
    for field in fields:
        old, new = field.read(before), field.read(after)
        changed = old != new
        top.append([(f"  {field.label:<{LABEL}}", "dim"), (old, "old" if changed else "plain")])
        line: Line = [(f"  {field.label:<{LABEL}}", "dim"), (new, "new" if changed else "plain")]
        note = field.note or ("" if changed else "kept")
        if note:
            line.append((f"  {note}", "kept" if note == "kept" else "note"))
        bottom.append(line)
    return top, bottom


def hex_lines(data: bytes, other: bytes, role: str, rows: list[int]) -> list[Line]:
    lines: list[Line] = []
    previous = None
    for row in rows:
        if previous is not None and row != previous + 1:
            lines.append([("  ⋯", "dim")])
        previous = row
        start = row * 16
        chunk = data[start : start + 16]
        line: Line = [(f"  {start:04x}  ", "dim")]
        for i, byte in enumerate(chunk):
            line.append((f"{byte:02x}", role if byte != other[start + i] else "plain"))
            line.append((" ", "plain"))
        line.append(("   " * (16 - len(chunk)) + " ", "plain"))
        for i, byte in enumerate(chunk):
            char = chr(byte) if 32 <= byte < 127 else "."
            line.append((char, role if byte != other[start + i] else "dim"))
        lines.append(line)
    return lines


def changed_rows(before: bytes, after: bytes, limit: int = 160) -> list[int]:
    if len(before) <= limit:
        return list(range((len(before) + 15) // 16))
    rows = {i // 16 for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b}
    return sorted(rows)


# Whole addresses and words, so a replaced address is highlighted as one piece.
_TOKEN = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]*(?:::?[0-9A-Fa-f]+)+|[\w-]+|\s+|.")
_FRAME = set("─│╭╮╰╯ ")


def text_diff(old: str, new: str) -> tuple[Line, Line]:
    a, b = _TOKEN.findall(old), _TOKEN.findall(new)
    top: Line = [("  ", "plain")]
    bottom: Line = [("  ", "plain")]
    for op, a1, a2, b1, b2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        before, after = "".join(a[a1:a2]), "".join(b[b1:b2])
        if op == "equal":
            top.append((before, "plain"))
            bottom.append((after, "plain"))
            continue
        # Padding and frame rules that only moved are not a replacement.
        top.append((before, "plain" if set(before) <= _FRAME else "old"))
        bottom.append((after, "plain" if set(after) <= _FRAME else "new"))
    return top, bottom


def panel(label: str, role: str, lines: list[Line]) -> list[Line]:
    return [[(label, role)], *lines, []]


def _line_svg(line: Line, row: int) -> str:
    y = TOP + PAD + row * LINE_HEIGHT
    parts, column = [], 0
    for text_, role in line:
        if not text_:
            continue
        # Runs of non-space characters, each stretched to its exact grid width.
        position = 0
        for word in text_.split(" "):
            if word:
                x = PAD + (column + position) * CHAR_WIDTH
                parts.append(
                    f'<text class="{_ROLE_CLASS[role]}" x="{x:.1f}" y="{y:.0f}" '
                    f'textLength="{len(word) * CHAR_WIDTH:.1f}">{html.escape(word)}</text>'
                )
            position += len(word) + 1
        column += len(text_)
    return "".join(parts)


def svg(title: str, lines: list[Line]) -> str:
    width = max(sum(len(t) for t, _ in line) for line in lines if line)
    w = int(PAD * 2 + max(width, 60) * CHAR_WIDTH)
    h = int(TOP + PAD + len(lines) * LINE_HEIGHT)
    styles = "".join(
        f".{_ROLE_CLASS[r]}{{fill:{c}{';font-weight:bold' if bold else ''}}}"
        for r, (c, bold) in COLOURS.items()
    )
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" '
        f'viewBox="0 0 {w} {h}" role="img" aria-label="{html.escape(title)}">',
        f"<title>{html.escape(title)}</title>",
        f"<style>text{{font-family:{FONT};font-size:{FONT_SIZE}px;white-space:pre}}{styles}</style>",
        '<rect width="100%" height="100%" rx="10" fill="#1b1b1a"/>',
        '<circle cx="20" cy="20" r="6" fill="#ff5f57"/><circle cx="40" cy="20" r="6" '
        'fill="#febc2e"/><circle cx="60" cy="20" r="6" fill="#28c840"/>',
        f'<text x="{w // 2}" y="24" fill="#7a7974" text-anchor="middle" style="font-family:'
        f'-apple-system,Segoe UI,Helvetica,Arial,sans-serif;font-size:12px">'
        f"{html.escape(title)}</text>",
    ]
    out += [_line_svg(line, row) for row, line in enumerate(lines)]
    out.append("</svg>")
    return "\n".join(part for part in out if part) + "\n"


def packet_picture(title: str, frame: bytes, fields: list[Field], *options: str) -> str:
    before, after, _ = one_packet(frame, *options)
    top, bottom = field_lines(fields, before, after)
    rows = changed_rows(before, after)
    lines = [
        *panel("before", "head", top + [[]] + hex_lines(before, after, "old", rows)),
        *panel("after flowmask", "head", bottom + [[]] + hex_lines(after, before, "new", rows)),
    ]
    return svg(title, lines[:-1])


# --- The examples ----------------------------------------------------------------------

ETH = [
    Field("Ethernet source", mac(6)),
    Field("Ethernet destination", mac(0)),
]


def example_ipv4() -> str:
    frame = ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 51514, 443, b"\x16\x03\x01")))
    return packet_picture(
        "IPv4 and TCP: client address replaced, both checksums adjusted",
        frame,
        [
            *ETH,
            Field("IPv4 source (client)", address(26, 4)),
            Field("IPv4 destination (server)", address(30, 4)),
            Field("IPv4 header checksum", hex16(24), "adjusted"),
            Field("TCP ports", lambda b: f"{port(34)(b)} → {port(36)(b)}"),
            Field("TCP checksum", hex16(50), "adjusted"),
        ],
    )


def example_ipv6() -> str:
    query = dns_query("www.example", qtype=28)
    frame = ethernet(
        ipv6(CLIENT6, SERVER6, 17, udp(CLIENT6, SERVER6, 53001, 53, query)), ethertype=0x86DD
    )
    return packet_picture(
        "IPv6 and UDP: client address replaced, UDP checksum adjusted",
        frame,
        [
            Field("IPv6 source (client)", address(22, 16)),
            Field("IPv6 destination (server)", address(38, 16)),
            Field("UDP checksum", hex16(60), "adjusted"),
            Field("DNS question", lambda b: "www.example"),
        ],
    )


def example_arp() -> str:
    frame = ethernet(arp(1, MAC, CLIENT, b"\0" * 6, ROUTER), ethertype=0x0806, dst=b"\xff" * 6)
    return packet_picture(
        "ARP: sender and target addresses replaced",
        frame,
        [
            Field("sender hardware address", mac(22)),
            Field("sender address", address(28, 4)),
            Field("target address", address(38, 4)),
        ],
    )


def example_icmp() -> str:
    inner = ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 53001, 33434, b"probe"))
    frame = ethernet(ipv4(ROUTER, CLIENT, 1, icmp(3, 3, b"\0" * 4, inner)))
    return packet_picture(
        "ICMP error: the packet it quotes is masked too",
        frame,
        [
            Field("IPv4 source (router)", address(26, 4)),
            Field("IPv4 destination (client)", address(30, 4)),
            Field("ICMP checksum", hex16(36), "adjusted"),
            Field("quoted IPv4 source", address(54, 4)),
            Field("quoted IPv4 destination", address(58, 4)),
            Field("quoted IPv4 header checksum", hex16(52), "adjusted"),
            Field("quoted UDP checksum", hex16(68), "adjusted"),
        ],
    )


def example_ndp() -> str:
    target = "fe80::1"
    body = b"\0" * 4 + pcapgen.a6(target)
    group = "ff02::1:ff00:1"
    frame = ethernet(
        ipv6(LINK6, group, 58, icmp6(LINK6, group, 135, 0, body), hop_limit=255), ethertype=0x86DD
    )
    return packet_picture(
        "IPv6 neighbour discovery: the address asked about is replaced",
        frame,
        [
            Field("IPv6 source", address(22, 16)),
            Field("neighbour solicitation target", address(62, 16)),
            Field("ICMPv6 checksum", hex16(56), "adjusted"),
        ],
    )


def _at(frame: bytes, needle: bytes) -> int:
    return frame.index(needle)


def example_dhcp() -> str:
    request = dhcp_request(MAC, HOST, fqdn=f"{HOST}.home.example")
    bcast = "255.255.255.255"
    frame = ethernet(ipv4("0.0.0.0", bcast, 17, udp("0.0.0.0", bcast, 68, 67, request)))
    hostname = _at(frame, HOST.encode())
    fqdn = _at(frame, f"{HOST}.home".encode())
    return packet_picture(
        "DHCP request: the host name and FQDN the device sends are replaced",
        frame,
        [
            Field("client hardware address", mac(70)),
            Field("option 12, host name", text(hostname, len(HOST))),
            Field("option 81, client FQDN", text(fqdn, len(HOST) + 13)),
            Field("UDP checksum", hex16(40), "adjusted"),
        ],
    )


def example_mdns() -> str:
    answer = mdns_announce(HOST, CLIENT, instance=INSTANCE)
    group = "224.0.0.251"
    frame = ethernet(ipv4(CLIENT, group, 17, udp(CLIENT, group, 5353, 5353, answer)))
    host = _at(frame, HOST.encode())
    service = _at(frame, INSTANCE.encode())
    data = frame.index(pcapgen.a4(CLIENT), 42)  # in the answer, after the UDP header
    return packet_picture(
        "mDNS: device names replaced; the address inside the answer is reported",
        frame,
        [
            Field("IPv4 source (client)", address(26, 4)),
            Field("A record name", lambda b: text(host, len(HOST))(b) + ".local"),
            Field("A record data", address(data, 4), "left as it was, reported"),
            Field("service instance name", text(service, len(INSTANCE))),
            Field("UDP checksum", hex16(40), "adjusted"),
        ],
    )


def example_netbios() -> str:
    nbns = nbns_register(HOST, CLIENT)
    bcast = "192.168.1.255"
    frame = ethernet(ipv4(CLIENT, bcast, 17, udp(CLIENT, bcast, 137, 137, nbns)))
    encoded = _at(frame, names.netbios_encode(HOST.encode()))
    return packet_picture(
        "NetBIOS: the name a device registers, in NetBIOS's encoded form",
        frame,
        [
            Field("IPv4 source (client)", address(26, 4)),
            Field("registered name", netbios(encoded)),
            Field("address in the registration", address(len(frame) - 4, 4), "left, reported"),
            Field("UDP checksum", hex16(40), "adjusted"),
        ],
    )


def example_text() -> str:
    log = (
        "╭─ opticflow ─ device 192.168.1.23 ──────────────────────────────────────╮\n"
        "│ CLIENT               SERVER                   APP        BYTES        │\n"
        "│ 192.168.1.23:51514   203.0.113.5:443          TLS        48.2 kB      │\n"
        "│ [fd00::23]:53001     [2001:db8:ffff::53]:53   DNS        312 B        │\n"
        "│ lab-laptop.local     224.0.0.251:5353         MDNS       1.1 kB       │\n"
        "╰───────────────────────────────────────────────────────────────────────╯\n"
    )
    cap = Capture()
    announce = mdns_announce(HOST, CLIENT)
    cap.add(
        ethernet(ipv4(CLIENT, "224.0.0.251", 17, udp(CLIENT, "224.0.0.251", 5353, 5353, announce)))
    )
    with tempfile.TemporaryDirectory() as temp:
        pcap = cap.write_pcap(Path(temp) / "x.pcap").read_bytes()
    masked, _ = run_flowmask({"phone.txt": log.encode(), "phone.pcap": pcap}, "--allow-leftovers")
    after = masked["phone.txt"].decode()
    top, bottom = [], []
    for old, new in zip(log.splitlines(), after.splitlines(), strict=True):
        a, b = text_diff(old, new)
        top.append(a)
        bottom.append(b)
    lines = [*panel("phone.txt", "head", top), *panel("phone.masked.txt", "head", bottom)]
    return svg("Text log: same mapping as the capture, columns kept straight", lines[:-1])


def example_report() -> str:
    cap = Capture()
    cap.add(ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 51514, 443, b"\x16\x03\x01"))))
    announce = mdns_announce(HOST, CLIENT, instance=INSTANCE)
    group = "224.0.0.251"
    cap.add(ethernet(ipv4(CLIENT, group, 17, udp(CLIENT, group, 5353, 5353, announce))))
    request = dhcp_request(MAC, HOST)
    bcast = "255.255.255.255"
    cap.add(ethernet(ipv4("0.0.0.0", bcast, 17, udp("0.0.0.0", bcast, 68, 67, request))))
    with tempfile.TemporaryDirectory() as temp:
        pcap = cap.write_pcap(Path(temp) / "x.pcap").read_bytes()
    _, report = run_flowmask({"phone.pcap": pcap})
    lines: list[Line] = [[("$ ", "new"), ("flowmask phone.pcap", "plain")]]
    for raw in report.splitlines():
        role = "plain"
        if raw.startswith("leftovers"):
            role = "note"
        elif raw.startswith("  ") and "masked as" in raw:
            role = "dim"
        indent = " " * (len(raw) - len(raw.lstrip()) + 4)
        while len(raw) > 92:  # wrapped for the picture, at a space
            cut = raw.rfind(" ", 0, 92)
            lines.append([(raw[:cut], role)])
            raw = indent + raw[cut + 1 :]
        lines.append([(raw, role)])
    lines.append([("$ ", "new"), ("echo $?", "plain")])
    lines.append([("1", "plain")])
    return svg("flowmask phone.pcap", lines)


EXAMPLES = {
    "text-log.svg": example_text,
    "ipv4-tcp.svg": example_ipv4,
    "ipv6-udp.svg": example_ipv6,
    "arp.svg": example_arp,
    "icmp-error.svg": example_icmp,
    "neighbour-discovery.svg": example_ndp,
    "dhcp.svg": example_dhcp,
    "mdns.svg": example_mdns,
    "netbios.svg": example_netbios,
    "report.svg": example_report,
}


def build(folder: Path) -> list[Path]:
    folder.mkdir(parents=True, exist_ok=True)
    written = []
    for name, make in EXAMPLES.items():
        path = folder / name
        path.write_text(make(), encoding="utf-8")
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        sys.stderr.write("usage: python scripts/make_examples.py FOLDER\n")
        return 2
    for path in build(Path(argv[0])):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
