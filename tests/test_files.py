"""Capture files: pcap variants, pcapng blocks, and files with bad lengths."""

from __future__ import annotations

import struct

import pytest
from checksums import check_frame
from conftest import changed_offsets
from pcapgen import (
    CLIENT,
    CLIENT6,
    SERVER,
    SERVER6,
    Capture,
    a4,
    a6,
    ethernet,
    ipv4,
    ipv6,
    tcp,
    udp,
)


def frames() -> list[bytes]:
    return [
        ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 1, 443, b"a"))),
        ethernet(ipv6(SERVER6, CLIENT6, 17, udp(SERVER6, CLIENT6, 53, 2, b"b")), ethertype=0x86DD),
    ]


def masked_path(path):
    return path.with_name(path.name.replace(".pcap", ".masked.pcap"))


@pytest.mark.parametrize("endian,nanos", [("<", False), (">", False), ("<", True), (">", True)])
def test_pcap_byte_orders_and_time_resolutions(tmp_path, run, endian, nanos):
    cap = Capture()
    for frame in frames():
        cap.add(frame)
    source = cap.write_pcap(tmp_path / "in.pcap", endian=endian, nanos=nanos)
    status, out, _ = run(source)
    assert status == 0, out
    before, after = source.read_bytes(), masked_path(source).read_bytes()
    assert len(before) == len(after)
    assert before[:24] == after[:24]  # file header untouched
    assert a4(CLIENT) not in after and a6(CLIENT6) not in after
    # timestamps and lengths of both records are unchanged
    assert before[24:40] == after[24:40]


@pytest.mark.parametrize("endian", ["<", ">"])
def test_pcapng_blocks(tmp_path, run, endian):
    cap = Capture()
    for frame in frames():
        cap.add(frame)
    cap.packets[0].comment = "seen from " + CLIENT
    source = cap.write_pcapng(
        tmp_path / "in.pcapng",
        endian=endian,
        interface_v4=CLIENT,
        names={CLIENT: "phone.example", SERVER: "www.example"},
    )
    status, out, _ = run(source)
    after = (tmp_path / "in.masked.pcapng").read_bytes()
    before = source.read_bytes()
    assert len(after) == len(before)
    assert a4(CLIENT) not in after and a6(CLIENT6) not in after
    assert b"phone.example" in after and b"www.example" in after and a4(SERVER) in after
    assert "2 replaced in file metadata" in out or "addresses replaced in file metadata" in out
    # The comment still names the client as text: reported, and the exit status says so.
    assert status == 1
    assert "pcapng options of packet 1" in out and "IPv4 address as text" in out
    assert CLIENT not in out


def test_pcapng_simple_packet_blocks(tmp_path, run):
    cap = Capture()
    cap.add(frames()[0])
    source = cap.write_pcapng(tmp_path / "in.pcapng", simple=True)
    status, out, _ = run(source)
    assert status == 0, out
    after = (tmp_path / "in.masked.pcapng").read_bytes()
    assert a4(CLIENT) not in after and "1 of 1 packet changed" in out


def test_pcapng_several_link_types(tmp_path, run):
    cap = Capture()
    cap.add(frames()[0])
    cap.add(ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 1, 2, b"raw")), linktype=101)
    source = cap.write_pcapng(tmp_path / "in.pcapng")
    status, out, _ = run(source)
    assert status == 0, out
    assert "2 of 2 packets changed" in out


def test_bad_lengths_never_crash_and_change_no_length(tmp_path, run):
    good = ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 1, 2, b"payload")))
    cap = Capture()
    cap.add(good, wirelen=len(good) - 10)  # captured length larger than on the wire
    cap.add(ethernet(ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 1, 2, b"x"), total=1500)))
    cap.add(ethernet(ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 1, 2, b"x"), total=10)))
    cap.add(ethernet(ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 1, 2, b"x"), ihl=3)))
    cap.add(ethernet(b"\x75" + bytes(19)))  # IP version 7
    cap.add(ethernet(b""))  # nothing after the Ethernet header
    cap.add(b"\x02\x00")  # shorter than an Ethernet header
    source = cap.write_pcap(tmp_path / "in.pcap", tail=struct.pack("<IIII", 1, 0, 400, 400) + good)
    status, out, err = run(source, "--allow-leftovers")
    assert status == 0, out + err
    before, after = source.read_bytes(), masked_path(source).read_bytes()
    assert len(before) == len(after)
    assert "packet 8 is cut short at the end of the file" in out
    assert "IPv4 header length 12 is below 20" in out
    assert a4(CLIENT) not in after


def test_truncated_record_header_at_end(tmp_path, run):
    cap = Capture()
    cap.add(frames()[0])
    source = cap.write_pcap(tmp_path / "in.pcap", tail=b"\x01\x02\x03")
    status, out, _ = run(source)
    assert status == 0
    assert "record header is cut short" in out
    assert masked_path(source).read_bytes()[-3:] == b"\x01\x02\x03"


def test_unsupported_link_type_is_left_alone_and_checked(tmp_path, run):
    cap = Capture()
    cap.add(frames()[0])  # the client, in a packet flowmask can read
    cap.add(b"\x00" * 8 + a4(CLIENT), linktype=147)  # a user-defined link type
    source = cap.write_pcapng(tmp_path / "in.pcapng")
    status, out, _ = run(source)
    assert status == 1
    assert "link-layer type 147 is not supported (1 packet, left as it was)" in out
    assert "packet 2, byte 8" in out and "IPv4 address bytes" in out


def test_only_addresses_and_checksums_change_across_a_whole_file(tmp_path, run):
    cap = Capture()
    for frame in frames() * 5:
        cap.add(frame)
    source = cap.write_pcap(tmp_path / "in.pcap")
    run(source)
    before, after = source.read_bytes(), masked_path(source).read_bytes()
    positions = changed_offsets(before, after)
    # 2 frames x 5: an IPv4 frame changes 4 address bytes plus 2 + 2 checksum
    # bytes at most; an IPv6 frame 16 address bytes plus 2.
    assert 0 < len(positions) <= 5 * (8 + 18)
    for record in range(10):
        start = 24 + sum(16 + len(f) for f in (frames() * 5)[:record])
        frame = after[start + 16 : start + 16 + len(frames()[record % 2])]
        assert all(check_frame(frame, 1).values())


def test_not_a_capture_is_treated_as_text(tmp_path, run):
    log = tmp_path / "list.txt"
    log.write_text(f"{CLIENT} -> {SERVER}\n")
    status, out, _ = run(log)
    assert status == 0
    assert (tmp_path / "list.masked.txt").read_text() == f"198.51.100.1 -> {SERVER}\n"
