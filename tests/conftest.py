from __future__ import annotations

import io
import struct
from pathlib import Path

import pytest
from pcapgen import CLIENT_NETS

from flowmask import cli


@pytest.fixture
def run(tmp_path):
    """Run flowmask with the test client ranges; returns (exit status, stdout, stderr)."""

    def runner(*args: str, client_nets: bool = True) -> tuple[int, str, str]:
        argv = [str(a) for a in args]
        if client_nets:
            for net in CLIENT_NETS:
                argv = ["--client-net", net, *argv]
        out, err = io.StringIO(), io.StringIO()
        arguments = cli.build_parser().parse_args(argv)
        try:
            status = cli.run(arguments, out, err)
        except (cli.Fatal, cli.MappingError, cli.captures.CaptureError) as error:
            err.write(f"flowmask: {error}\n")
            status = cli.EXIT_ERROR
        return status, out.getvalue(), err.getvalue()

    return runner


def read_pcap(path: Path) -> tuple[int, list[tuple[bytes, int]]]:
    """(link type, [(captured bytes, wire length), ...]) from a classic pcap file."""
    data = path.read_bytes()
    endian = "<" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0xFFFF
    position, records = 24, []
    while position + 16 <= len(data):
        caplen, wirelen = struct.unpack(endian + "II", data[position + 8 : position + 16])
        records.append((data[position + 16 : position + 16 + caplen], wirelen))
        position += 16 + caplen
    return linktype, records


def changed_offsets(before: bytes, after: bytes) -> list[int]:
    assert len(before) == len(after)
    return [i for i, (a, b) in enumerate(zip(before, after, strict=True)) if a != b]
