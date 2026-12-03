"""Packets: every kind flowmask rewrites, checked by an independent full recomputation."""

from __future__ import annotations

import ipaddress
import struct
import zlib

import pytest
from checksums import check_frame, checksum_offsets, internet_checksum
from conftest import changed_offsets, read_pcap
from pcapgen import (
    CLIENT,
    CLIENT2,
    CLIENT6,
    MAC_CLIENT,
    MAC_ROUTER,
    ROUTER,
    SERVER,
    SERVER2,
    SERVER6,
    SYN,
    Capture,
    a4,
    a6,
    arp,
    ethernet,
    icmp,
    icmp6,
    ipv4,
    ipv6,
    null_header,
    sll,
    sll2,
    tcp,
    udp,
)

CLIENT_BYTES = [a4(CLIENT), a4(CLIENT2), a4(ROUTER), a6(CLIENT6)]


def v4_frames() -> list[bytes]:
    c, s = CLIENT, SERVER
    quoted = ipv4(c, SERVER2, 17, udp(c, SERVER2, 5000, 9999, b"hello"))
    redirect = icmp(5, 1, a4(ROUTER), quoted[:28])
    return [
        ethernet(ipv4(c, s, 6, tcp(c, s, 51000, 443, b"data"))),
        ethernet(ipv4(s, c, 17, udp(s, c, 443, 51000, b"x" * 33))),
        ethernet(ipv4(c, s, 1, icmp(8, 0, b"\0\1\0\1", b"ping"))),
        ethernet(ipv4(c, s, 6, tcp(c, s, 1, 2, flags=SYN)), vlans=((0x8100, 10),)),
        ethernet(ipv4(c, s, 17, udp(c, s, 1, 2, b"q")), vlans=((0x88A8, 100), (0x8100, 10))),
        ethernet(arp(1, MAC_CLIENT, CLIENT, b"\0" * 6, ROUTER), ethertype=0x0806),
        ethernet(arp(2, MAC_ROUTER, ROUTER, MAC_CLIENT, CLIENT), ethertype=0x0806),
        # The router reports that the client's UDP packet could not be delivered.
        ethernet(ipv4(ROUTER, c, 1, icmp(3, 3, b"\0" * 4, quoted[:36]))),
        ethernet(ipv4(ROUTER, c, 1, redirect)),
        # IP in IP, and IPv4 options
        ethernet(ipv4(SERVER2, s, 4, ipv4(c, s, 17, udp(c, s, 7, 8, b"tunnelled")))),
        ethernet(ipv4(c, s, 17, udp(c, s, 9, 10, b"o"), options=b"\x01\x01\x01\x00")),
    ]


def v6_frames() -> list[bytes]:
    c, s = CLIENT6, SERVER6
    quoted = ipv6(c, s, 17, udp(c, s, 4000, 53, b"query"))
    ns_body = b"\0" * 4 + a6(c) + b"\x01\x01" + MAC_CLIENT
    return [
        ethernet(ipv6(c, s, 6, tcp(c, s, 51000, 443, b"six")), ethertype=0x86DD),
        ethernet(ipv6(s, c, 17, udp(s, c, 53, 51000, b"answer")), ethertype=0x86DD),
        ethernet(ipv6(c, s, 58, icmp6(c, s, 128, 0, b"\0\1\0\1ping")), ethertype=0x86DD),
        ethernet(ipv6(s, c, 58, icmp6(s, c, 135, 0, ns_body)), ethertype=0x86DD),
        ethernet(ipv6(s, c, 58, icmp6(s, c, 1, 4, b"\0" * 4 + quoted)), ethertype=0x86DD),
        ethernet(ipv4(CLIENT, SERVER, 41, ipv6(c, s, 17, udp(c, s, 1, 2, b"6in4")))),
        # A hop-by-hop options header (next header UDP, one PadN option) in front of UDP
        ethernet(
            ipv6(c, s, 0, b"\x11\x00\x01\x04\0\0\0\0" + udp(c, s, 1, 2, b"hbh")),
            ethertype=0x86DD,
        ),
    ]


def mask_capture(tmp_path, run, cap: Capture, name="in.pcap", **write) -> list[tuple[bytes, int]]:
    source = cap.write_pcap(tmp_path / name, **write)
    status, out, err = run(source, "--allow-leftovers")
    assert status == 0, out + err
    return read_pcap(tmp_path / name.replace(".pcap", ".masked.pcap"))[1]


def test_every_kind_rewritten_with_correct_checksums(tmp_path, run):
    cap = Capture()
    frames = v4_frames() + v6_frames()
    for frame in frames:
        cap.add(frame)
    masked = mask_capture(tmp_path, run, cap)
    assert len(masked) == len(frames)
    for index, (frame, (after, _)) in enumerate(zip(frames, masked, strict=True)):
        before_ok = check_frame(frame, 1)
        assert all(before_ok.values()), f"generator made a bad frame {index}"
        after_ok = check_frame(after, 1)
        assert after_ok == before_ok, f"frame {index}: {after_ok}"
        for packed in CLIENT_BYTES:
            assert packed not in after, f"frame {index} still holds a client address"
        # Only address bytes and checksum fields may differ.
        allowed = set(checksum_offsets(frame, 1))
        for packed in CLIENT_BYTES:
            start = frame.find(packed)
            while start != -1:
                allowed.update(range(start, start + len(packed)))
                start = frame.find(packed, start + 1)
        assert set(changed_offsets(frame, after)) <= allowed, f"frame {index}"


@pytest.mark.parametrize(
    "linktype,wrap",
    [
        (101, lambda ip: ip),
        (228, lambda ip: ip),
        (113, lambda ip: sll(ip)),
        (276, lambda ip: sll2(ip)),
        (0, lambda ip: null_header(ip)),
        (0, lambda ip: null_header(ip, family=2, endian=">")),
        (108, lambda ip: null_header(ip, endian=">")),
    ],
)
def test_other_link_layers(tmp_path, run, linktype, wrap):
    packet = ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 1000, 80, b"GET"))
    cap = Capture(linktype=linktype)
    cap.add(wrap(packet))
    ((after, _),) = mask_capture(tmp_path, run, cap)
    assert a4(CLIENT) not in after
    assert all(check_frame(after, linktype).values())


def test_cut_short_packets_get_the_same_bytes_as_whole_ones(tmp_path, run):
    """Masking a packet cut at byte k gives exactly the first k bytes of the whole one masked.

    That holds for every cut, checksums included, except where the cut leaves
    out bytes a captured value depends on: a cut through an address (tested
    separately), between the two bytes of a checksum, or after a checksum but
    before the end of an address it covers. What was never captured cannot be
    known.
    """
    frames = v4_frames() + v6_frames()
    cap = Capture()
    plan = []
    for frame in frames:
        cap.add(frame)
        skip = set()
        sums = checksum_offsets(frame, 1)
        for packed in CLIENT_BYTES:
            start = frame.find(packed)
            while start != -1:
                end = start + len(packed)
                skip.update(range(start + 1, end))
                # a checksum just before this address, captured while the address is not
                if any(start - 40 <= f < start for f in sums):
                    skip.update(range(min(f for f in sums if f >= start - 40) + 2, end))
                start = frame.find(packed, start + 1)
        skip.update(c for c in range(len(frame)) if c in sums and c - 1 in sums)
        if _quotes(frame):
            # An ICMP error's checksum also covers the quoted packet's checksums.
            icmp_sum = 36 if frame[12:14] == b"\x08\x00" else 56
            skip.update(range(icmp_sum + 2, max(sums) + 1))
        for cut in range(1, len(frame)):
            if cut not in skip:
                cap.add(frame, caplen=cut)
                plan.append((len(cap.packets) - 1, frame, cut))
    masked = mask_capture(tmp_path, run, cap)
    whole = {}
    index = 0
    for frame in frames:
        whole[frame] = masked[index][0]
        index += 1 + sum(1 for _, f, _ in plan if f is frame)
    for position, frame, cut in plan:
        data, wirelen = masked[position]
        assert wirelen == len(frame) and len(data) == cut
        assert data == whole[frame][:cut], f"cut at {cut} of {len(frame)}"


def _quotes(frame: bytes) -> bool:
    """Is this an ICMP or ICMPv6 error carrying a quoted packet (Ethernet, no VLAN)?"""
    if frame[12:14] == b"\x08\x00":
        return frame[23] == 1 and frame[34] in (3, 4, 5, 11, 12)
    return frame[12:14] == b"\x86\xdd" and frame[20] == 58 and frame[54] in (1, 2, 3, 4)


def test_cut_through_an_address_replaces_what_was_captured(tmp_path, run):
    frame = ethernet(ipv4(SERVER, CLIENT, 17, udp(SERVER, CLIENT, 53, 5353, b"x")))
    cap = Capture()
    cap.add(frame)
    cap.add(frame, caplen=14 + 16 + 2)  # two bytes of the destination address
    masked = mask_capture(tmp_path, run, cap)
    dummy = masked[0][0][30:34]
    assert masked[1][0][30:32] == dummy[:2]


def test_bad_checksums_stay_bad_by_the_same_amount(tmp_path, run):
    good = ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 1, 2, b"z")))
    bad = ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 1, 2, b"z", csum=0x1234)))
    offload = ethernet(ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 1, 2, b"y", csum=0xFFFE)))
    cap = Capture()
    for frame in (good, bad, offload):
        cap.add(frame)
    masked = [m for m, _ in mask_capture(tmp_path, run, cap)]
    assert check_frame(masked[0], 1)["tcp"]
    assert not check_frame(masked[1], 1)["tcp"]
    assert not check_frame(masked[2], 1)["udp"]

    original_gap = (0x1234 - struct.unpack("!H", good[50:52])[0]) % 0xFFFF
    stored = struct.unpack("!H", masked[1][50:52])[0]
    masked_gap = (stored - struct.unpack("!H", masked[0][50:52])[0]) % 0xFFFF
    assert original_gap == masked_gap


def test_udp_zero_checksum_stays_zero(tmp_path, run):
    cap = Capture()
    cap.add(ethernet(ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 1, 2, b"q", zero=True))))
    ((after, _),) = mask_capture(tmp_path, run, cap)
    assert after[40:42] == b"\0\0"


def test_fragments_keep_the_whole_datagram_checksum_correct(tmp_path, run):
    datagram = udp(CLIENT, SERVER, 5000, 6000, bytes(range(256)) * 4)  # 1032 bytes
    first, second = datagram[:520], datagram[520:]
    cap = Capture()
    cap.add(ethernet(ipv4(CLIENT, SERVER, 17, first, ident=7, frag=0x2000)))
    cap.add(ethernet(ipv4(CLIENT, SERVER, 17, second, ident=7, frag=520 // 8)))
    masked = [m for m, _ in mask_capture(tmp_path, run, cap)]
    for frame in masked:
        assert check_frame(frame, 1)["ipv4"]
    whole = masked[0][34:] + masked[1][34:]
    source, destination = masked[0][26:30], masked[0][30:34]
    pseudo = source + destination + struct.pack("!BBH", 0, 17, len(whole))
    assert internet_checksum(pseudo + whole) == 0
    assert source != a4(CLIENT)


def test_frame_check_sequence_recomputed_when_it_was_right(tmp_path, run):
    frame = ethernet(ipv4(CLIENT, SERVER, 17, udp(CLIENT, SERVER, 1, 2, b"fcs")))
    right = frame + zlib.crc32(frame).to_bytes(4, "little")
    wrong = frame + b"\xde\xad\xbe\xef"
    cap = Capture()
    cap.add(right)
    cap.add(wrong)
    masked = [m for m, _ in mask_capture(tmp_path, run, cap, fcs_words=2)]
    assert zlib.crc32(masked[0][:-4]).to_bytes(4, "little") == masked[0][-4:]
    assert masked[1][-4:] == b"\xde\xad\xbe\xef"
    assert a4(CLIENT) not in masked[0]


def test_ipv4_mapped_address_in_ipv6_header(tmp_path, run):
    mapped = "::ffff:" + CLIENT
    packet = ipv6(mapped, SERVER6, 17, udp(mapped, SERVER6, 1, 2, b"m"))
    cap = Capture()
    cap.add(ethernet(packet, ethertype=0x86DD))
    ((after, _),) = mask_capture(tmp_path, run, cap)
    source = ipaddress.IPv6Address(after[22:38])
    assert source.ipv4_mapped is not None and str(source.ipv4_mapped) != CLIENT
    assert all(check_frame(after, 1).values())
