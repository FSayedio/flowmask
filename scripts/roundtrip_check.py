#!/usr/bin/env python3
"""Show that masking a capture loses nothing an analysis needs.

    scripts/roundtrip_check.py ORIGINAL.pcap [--client-net CIDR ...]
    scripts/roundtrip_check.py ORIGINAL.pcap --masked MASKED.pcap --map MAP.json

Without --masked, flowmask is run on ORIGINAL into a temporary folder (which
is removed afterwards) with --map-out, so the mapping is known.

Then:
1. ndpiReader labels the flows of both captures.
2. Flows are matched by protocol, ports, server address and client address
   translated through the mapping, never by order or flow id. Device names in
   the original's server-name field are translated through the name mapping.
3. Reported: flows in each, flows present in only one, and for matched flows
   any difference in application, server name, packets, bytes, start time,
   duration or which side is the client.
4. flowreel summary must give identical per-application totals, and flowreel
   list must turn the same flows round (its client/server direction fix).
5. If tshark is installed, checksum errors and malformed packets are counted
   in both; the masked capture must have none the original did not have.

The report holds counts and differences, and shows client addresses and
device names only as their dummies: a server name is shown as it should read
after masking, so it holds nothing the masked capture does not. Server
addresses and domain names appear as they are.
"""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
COLUMNS = {
    "protocol": ["protocol", "proto"],
    "first": ["first_seen", "first_seen_ms"],
    "last": ["last_seen", "last_seen_ms"],
    "duration": ["duration"],
    "src_ip": ["src_ip"],
    "src_port": ["src_port"],
    "dst_ip": ["dst_ip"],
    "dst_port": ["dst_port"],
    "app": ["ndpi_proto", "proto_name"],
    "name": ["server_name_sni", "server_name", "host_server_name"],
    "up_pkts": ["c_to_s_pkts", "src2dst_packets"],
    "up_bytes": ["c_to_s_bytes", "src2dst_bytes"],
    "down_pkts": ["s_to_c_pkts", "dst2src_packets"],
    "down_bytes": ["s_to_c_bytes", "dst2src_bytes"],
}
COMPARED = ["app", "name", "up_pkts", "up_bytes", "down_pkts", "down_bytes", "first", "duration"]


class CheckError(Exception):
    pass


# Flows --------------------------------------------------------------------------


@dataclass
class Flow:
    protocol: str
    src: tuple[str, int]
    dst: tuple[str, int]
    values: dict[str, str]

    def key(self) -> tuple:
        return (self.protocol, frozenset((self.src, self.dst)))


def parse_ndpi_csv(text: str) -> list[Flow]:
    lines = text.splitlines()
    if not lines:
        return []
    header = lines[0].lstrip("#")
    delimiter = max("|,;\t", key=header.count)
    reader = csv.reader(io.StringIO("\n".join([header, *lines[1:]])), delimiter=delimiter)
    names = [n.strip().lower() for n in next(reader)]
    index = {}
    for field, options in COLUMNS.items():
        for option in options:
            if option in names:
                index[field] = names.index(option)
                break
    missing = [
        f for f in ("protocol", "src_ip", "src_port", "dst_ip", "dst_port") if f not in index
    ]
    if missing:
        raise CheckError(f"ndpiReader's CSV has no {', '.join(missing)} column")
    flows = []
    for row in reader:
        if not row or len(row) < len(names) - 1:
            continue
        get = {f: row[i].strip() if i < len(row) else "" for f, i in index.items()}
        flows.append(
            Flow(
                get["protocol"],
                (canonical(get["src_ip"]), int(get["src_port"] or 0)),
                (canonical(get["dst_ip"]), int(get["dst_port"] or 0)),
                get,
            )
        )
    return flows


def canonical(address: str) -> str:
    """One spelling per address (ndpiReader and Python write IPv6 zeros differently)."""
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return address


def run_ndpi(reader: str, capture: Path, folder: Path, name: str) -> list[Flow]:
    output = folder / f"{name}.csv"
    result = subprocess.run(
        [reader, "-q", "-i", str(capture), "-C", str(output)],
        capture_output=True,
        text=True,
        errors="replace",
    )
    if result.returncode != 0 or not output.exists():
        raise CheckError(f"ndpiReader failed on the {name} capture: {result.stderr.strip()[-300:]}")
    return parse_ndpi_csv(output.read_text(encoding="utf-8", errors="replace"))


def translate(flow: Flow, mapping: dict[str, str], names=None) -> Flow:
    """The original flow as it should look after masking: addresses through the
    mapping, and device names in the server-name field through the name mapping."""

    def side(endpoint):
        address, port = endpoint
        return (_dummy(address, mapping), port)

    values = flow.values
    if names and values.get("name"):
        # nDPI prints the name's bytes, and flowmask's dummies match a name's
        # length in bytes there (not in characters, as in text logs).
        raw = bytearray(values["name"].encode("utf-8", "surrogateescape"))
        names.mask_bytes(raw)
        values = {**values, "name": raw.decode("utf-8", "surrogateescape")}
    return Flow(flow.protocol, side(flow.src), side(flow.dst), values)


def _dummy(address: str, mapping: dict[str, str]) -> str:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return address
    inner = parsed.ipv4_mapped if parsed.version == 6 and parsed.ipv4_mapped else parsed
    found = mapping.get(str(inner))
    if found is None:
        return str(parsed)
    if inner is not parsed:
        return f"::ffff:{found}"
    return found


@dataclass
class Comparison:
    original: int
    masked: int
    only_original: list[Flow]
    only_masked: list[Flow]
    differences: list[tuple[Flow, str, str, str]]  # flow (masked view), field, before, after
    matched: int


def compare(
    original: list[Flow], masked: list[Flow], mapping: dict[str, str], names=None
) -> Comparison:
    groups_a: dict[tuple, list[Flow]] = defaultdict(list)
    groups_b: dict[tuple, list[Flow]] = defaultdict(list)
    for flow in original:
        translated = translate(flow, mapping, names)
        groups_a[translated.key()].append(translated)
    for flow in masked:
        groups_b[flow.key()].append(flow)
    only_a, only_b, differences = [], [], []
    matched = 0
    for key in set(groups_a) | set(groups_b):
        a = sorted(groups_a.get(key, []), key=lambda f: _number(f.values.get("first")))
        b = sorted(groups_b.get(key, []), key=lambda f: _number(f.values.get("first")))
        for x, y in zip(a, b, strict=False):
            matched += 1
            if (x.src, x.dst) != (y.src, y.dst):
                differences.append((y, "client side", _side(x), _side(y)))
            for field in COMPARED:
                before, after = x.values.get(field, ""), y.values.get(field, "")
                if before != after:
                    differences.append((y, field, before, after))
        only_a.extend(a[len(b) :])
        only_b.extend(b[len(a) :])
    return Comparison(len(original), len(masked), only_a, only_b, differences, matched)


def name_masker(entries: list[dict]):
    """flowmask's own name masker for the names in a map file (numbered in order)."""
    if not entries:
        return None
    src = HERE.parent / "src"
    if src.is_dir() and str(src) not in sys.path:
        sys.path.insert(0, str(src))
    from flowmask.names import NameMasker

    return NameMasker(
        (e["name"].encode("utf-8", "surrogateescape"), number)
        for number, e in enumerate(entries, 1)
    )


def _number(text) -> float:
    try:
        return float(text)
    except (TypeError, ValueError):
        return 0.0


def _side(flow: Flow) -> str:
    return f"{_endpoint(flow.src)} -> {_endpoint(flow.dst)}"


def _endpoint(endpoint: tuple[str, int]) -> str:
    address, port = endpoint
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


# flowreel -----------------------------------------------------------------------

_LIST_ROW = re.compile(
    r"^(?P<start>\S+)\s+(?P<client>\S+)\s+(?P<server>\S+)\s+(?P<l4>\S+)\s+(?P<app>\S+)\s+"
    r"(?P<bytes>[\d.]+ \S+)\s*(?P<name>.*)$"
)


def flowreel(command: str, program: str, capture: Path) -> str:
    result = subprocess.run(
        [program, command, str(capture)], capture_output=True, text=True, errors="replace"
    )
    if result.returncode != 0:
        if "contains no flows" in result.stderr:
            return ""
        raise CheckError(f"flowreel {command} failed: {result.stderr.strip()[-300:]}")
    return result.stdout


def summary_rows(text: str) -> list[str]:
    """flowreel summary lines, sorted: applications with equal totals may come in any order."""
    return sorted(line.rstrip() for line in text.splitlines())


def _split_endpoint(text: str) -> tuple[str, int]:
    address, _, port = text.rpartition(":")
    address = address.strip("[]")
    return address, int(port) if port.isdigit() else 0


def flowreel_directions(listing: str) -> list[tuple[str, tuple, tuple]]:
    rows = []
    for line in listing.splitlines()[1:]:
        match = _LIST_ROW.match(line.strip())
        if match:
            address, port = _split_endpoint(match.group("client"))
            client = (canonical(address), port)
            address, port = _split_endpoint(match.group("server"))
            server = (canonical(address), port)
            rows.append((match.group("l4"), client, server))
    return rows


def compare_directions(before: str, after: str, mapping: dict[str, str]) -> tuple[int, list]:
    """Flows flowreel turned round differently. Returns (flows compared, differences)."""
    a = Counter()
    for l4, client, server in flowreel_directions(before):
        a[
            (l4, (_dummy(client[0], mapping), client[1]), (_dummy(server[0], mapping), server[1]))
        ] += 1
    b = Counter(flowreel_directions(after))
    changed = []
    for key, count in a.items():
        l4, client, server = key
        flipped = (l4, server, client)
        if b.get(key, 0) < count and b.get(flipped, 0):
            changed.append(key)
    return sum(a.values()), changed


def address_kind(address: str) -> str:
    """A category for a real address, so a report can explain without naming it."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return "not an address"
    if parsed in ipaddress.ip_network("100.64.0.0/10"):
        return "shared (100.64.0.0/10, not private to Python)"
    if parsed.is_link_local:
        return "link-local"
    if parsed.is_private:
        return "private"
    return "public"


# tshark -------------------------------------------------------------------------

CHECKSUM_FILTER = " || ".join(
    f"{p}.checksum.status == 0" for p in ("ip", "tcp", "udp", "icmp", "icmpv6")
)


def tshark_problems(tshark: str, capture: Path) -> dict[str, set[int]]:
    """Frame numbers with a bad checksum, and with a malformed-packet error."""
    found: dict[str, set[int]] = {}
    for name, display in (("bad checksum", CHECKSUM_FILTER), ("malformed", "_ws.malformed")):
        result = subprocess.run(
            [
                tshark,
                "-n",
                "-r",
                str(capture),
                "-o",
                "ip.check_checksum:TRUE",
                "-o",
                "tcp.check_checksum:TRUE",
                "-o",
                "udp.check_checksum:TRUE",
                "-Y",
                display,
                "-T",
                "fields",
                "-e",
                "frame.number",
            ],
            capture_output=True,
            text=True,
            errors="replace",
        )
        if result.returncode != 0:
            raise CheckError(f"tshark failed: {result.stderr.strip()[-300:]}")
        found[name] = {int(n) for n in result.stdout.split() if n.isdigit()}
    return found


# Running ------------------------------------------------------------------------


def run_flowmask(original: Path, folder: Path, client_nets: list[str]) -> tuple[Path, Path, str]:
    map_path = folder / "mapping.json"
    command = [
        sys.executable,
        "-m",
        "flowmask",
        str(original),
        "-o",
        str(folder),
        "--map-out",
        str(map_path),
        "--allow-leftovers",
    ]
    for net in client_nets:
        command += ["--client-net", net]
    env = dict(os.environ)
    src = HERE.parent / "src"
    if src.is_dir():
        env["PYTHONPATH"] = str(src) + os.pathsep + env.get("PYTHONPATH", "")
    result = subprocess.run(command, capture_output=True, text=True, errors="replace", env=env)
    if result.returncode != 0:
        raise CheckError(f"flowmask failed: {result.stderr.strip()}")
    masked = next(p for p in folder.iterdir() if ".masked." in p.name)
    leftovers = next(
        (line for line in result.stdout.splitlines() if line.startswith("leftovers")), ""
    )
    return masked, map_path, leftovers


def report(args: argparse.Namespace, out) -> int:
    original = Path(args.original)
    reader = args.ndpireader or os.environ.get("FLOWREEL_NDPIREADER") or shutil.which("ndpiReader")
    if not reader:
        raise CheckError("ndpiReader is not installed (brew install ndpi)")
    with tempfile.TemporaryDirectory(prefix="roundtrip-") as temp:
        folder = Path(temp)
        leftovers = ""
        if args.masked:
            masked, map_path = Path(args.masked), Path(args.map)
        else:
            masked, map_path, leftovers = run_flowmask(original, folder, args.client_net)
        saved = json.loads(map_path.read_text())
        mapping = saved["map"]
        names = name_masker(saved.get("names", []))
        a = run_ndpi(reader, original, folder, "original")
        b = run_ndpi(reader, masked, folder, "masked")
        result = compare(a, b, mapping, names)
        problems = 0

        out.write(f"round-trip check: {original.name}\n")
        out.write(f"  clients mapped: {len(mapping)}\n")
        out.write(f"  device names mapped: {len(saved.get('names', []))}\n")
        if leftovers:
            out.write(f"  flowmask {leftovers}\n")
        out.write(
            f"  flows: original {result.original}, masked {result.masked}, "
            f"matched {result.matched}\n"
        )
        for label, flows in (
            ("only in the original", result.only_original),
            ("only in the masked", result.only_masked),
        ):
            out.write(f"  flows {label}: {len(flows)}\n")
            for flow in flows[:20]:
                out.write(f"    {flow.protocol} {_side(flow)} {flow.values.get('app', '')}\n")
            problems += len(flows)
        out.write(f"  differences in matched flows: {len(result.differences)}\n")
        by_field = Counter(field for _, field, _, _ in result.differences)
        for field, count in sorted(by_field.items()):
            out.write(f"    {field}: {count}\n")
        for flow, field, before, after in result.differences[:20]:
            out.write(f"    {flow.protocol} {_side(flow)}: {field} {before!r} -> {after!r}\n")
        problems += len(result.differences)

        program = args.flowreel or shutil.which("flowreel")
        if program:
            same = summary_rows(flowreel("summary", program, original)) == summary_rows(
                flowreel("summary", program, masked)
            )
            out.write("  flowreel summary: " + ("identical\n" if same else "DIFFERENT\n"))
            problems += 0 if same else 1
            compared, turned = compare_directions(
                flowreel("list", program, original), flowreel("list", program, masked), mapping
            )
            out.write(
                f"  flowreel direction fix: {compared} flows, "
                f"{len(turned)} turned round differently\n"
            )
            reverse = {v: k for k, v in mapping.items()}
            for l4, client, server in turned[:20]:
                kinds = [address_kind(reverse.get(e[0], e[0])) for e in (client, server)]
                out.write(
                    f"    {l4} {_endpoint(client)} -> {_endpoint(server)} "
                    f"(originally {kinds[0]} -> {kinds[1]})\n"
                )
            problems += len(turned)
        else:
            out.write("  flowreel: not installed, skipped\n")

        tshark = args.tshark or shutil.which("tshark")
        if tshark:
            before, after = tshark_problems(tshark, original), tshark_problems(tshark, masked)
            for name in before:
                new = sorted(after[name] - before[name])
                out.write(
                    f"  tshark {name}: original {len(before[name])}, "
                    f"masked {len(after[name])}, new in masked {len(new)}\n"
                )
                if new:
                    out.write(f"    frames: {', '.join(map(str, new[:30]))}\n")
                problems += len(new)
        else:
            out.write("  tshark: not installed, skipped\n")
        out.write("  result: " + ("PASS" if problems == 0 else f"{problems} problems") + "\n")
        return 0 if problems == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("original", help="the original capture")
    parser.add_argument("--masked", help="an already masked capture (needs --map)")
    parser.add_argument("--map", help="the map file flowmask saved with --map-out")
    parser.add_argument("--client-net", action="append", default=[], metavar="CIDR")
    parser.add_argument("--ndpireader", help="path to ndpiReader")
    parser.add_argument("--flowreel", help="path to flowreel")
    parser.add_argument("--tshark", help="path to tshark")
    args = parser.parse_args(argv)
    if bool(args.masked) != bool(args.map):
        parser.error("--masked and --map go together")
    try:
        return report(args, sys.stdout)
    except CheckError as error:
        sys.stderr.write(f"roundtrip_check: {error}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
