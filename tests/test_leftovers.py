"""Verification: known leftovers are found, located and reported by dummy address only."""

from __future__ import annotations

import struct

from pcapgen import (
    CLIENT,
    MAC_CLIENT,
    ROUTER,
    SERVER,
    Capture,
    dhcp_ack,
    dns_answer_a,
    dns_query,
    ethernet,
    ipv4,
    ptr_name,
    tcp,
    udp,
)


def leftover_capture(tmp_path):
    cap = Capture()
    # 1. Ordinary traffic: fully masked.
    cap.add(ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 50000, 443, b"x"))))
    # 2. A DHCP acknowledgement offering the client its address (yiaddr).
    cap.add(
        ethernet(
            ipv4(
                ROUTER,
                "255.255.255.255",
                17,
                udp(ROUTER, "255.255.255.255", 67, 68, dhcp_ack(MAC_CLIENT, CLIENT, ROUTER)),
            )
        )
    )
    # 3. A reverse lookup of the client's address.
    query = dns_query(ptr_name(CLIENT), qtype=12)
    cap.add(ethernet(ipv4(CLIENT, ROUTER, 17, udp(CLIENT, ROUTER, 5000, 53, query))))
    # 4. An mDNS announcement giving the client's address for its name.
    answer = dns_answer_a("phone.example", CLIENT, txid=0)
    cap.add(
        ethernet(ipv4(CLIENT, "224.0.0.251", 17, udp(CLIENT, "224.0.0.251", 5353, 5353, answer)))
    )
    # 5. SSDP: the address as text in a URL.
    ssdp = f"NOTIFY * HTTP/1.1\r\nLOCATION: http://{CLIENT}:8080/desc.xml\r\n\r\n".encode()
    cap.add(
        ethernet(
            ipv4(CLIENT, "239.255.255.250", 17, udp(CLIENT, "239.255.255.250", 1900, 1900, ssdp))
        )
    )
    return cap.write_pcap(tmp_path / "left.pcap")


def test_known_leftovers_are_reported_with_place(tmp_path, run):
    source = leftover_capture(tmp_path)
    status, out, err = run(source)
    assert status == 1, out + err
    assert (tmp_path / "left.masked.pcap").exists()
    lines = out.splitlines()

    def line_for(text):
        found = [line for line in lines if text in line]
        assert found, f"{text!r} not in report:\n{out}"
        return found[0]

    assert "packet 2" in line_for("DHCP field yiaddr (address offered)")
    assert "packet 3" in line_for("reverse lookup name in DNS wire format")
    assert "DNS question name" in line_for("reverse lookup name in DNS wire format")
    assert "packet 4" in line_for("DNS answer A record data")
    assert "packet 5" in line_for("(SSDP)")
    assert "IPv4 address as text" in line_for("(SSDP)")
    assert "the client masked as 198.51.100.1" in line_for("yiaddr")
    assert not any("packet 1," in line for line in lines)
    # Real client addresses never appear in the report.
    assert CLIENT not in out and ROUTER not in out


def test_allow_leftovers_exits_zero_but_still_reports(tmp_path, run):
    status, out, _ = run(leftover_capture(tmp_path), "--allow-leftovers")
    assert status == 0
    # yiaddr, the router's siaddr and option 54, the PTR name, mDNS and SSDP
    assert "leftovers: 6 places still hold a client address" in out


def test_show_map_names_real_addresses_on_request(tmp_path, run):
    status, out, _ = run(leftover_capture(tmp_path), "--allow-leftovers", "--show-map")
    assert f"{CLIENT} -> 198.51.100.1" in out
    assert f"(the client masked as 198.51.100.1 ({CLIENT})" not in out  # shown, not doubled
    assert f"({CLIENT})" in out


def test_text_leftovers_have_line_and_column(tmp_path, run):
    log = tmp_path / "notes.txt"
    # The comma form (as in FTP) and a version-like string are not replaced,
    # so both are reported.
    log.write_text(f"ok {CLIENT}\nPORT 192,0,2,10,4,1\nbuild 1.{CLIENT}.4\n")
    status, out, _ = run(log)
    assert status == 1
    assert "line 2, column 6" in out and "comma-separated form" in out
    assert "line 3" in out
    assert "line 1" not in out


def test_stun_xor_mapped_form_is_found(tmp_path, run):
    cookie = bytes.fromhex("2112a442")
    packed = bytes(int(x) for x in CLIENT.split("."))
    xored = bytes(a ^ b for a, b in zip(packed, cookie, strict=True))
    attribute = struct.pack("!HHBBH", 0x0020, 8, 0, 1, 50000 ^ 0x2112) + xored
    message = struct.pack("!HHI12s", 0x0101, len(attribute), 0x2112A442, b"t" * 12) + attribute
    cap = Capture()
    cap.add(ethernet(ipv4(SERVER, CLIENT, 17, udp(SERVER, CLIENT, 3478, 50000, message))))
    status, out, _ = run(cap.write_pcap(tmp_path / "stun.pcap"))
    assert status == 1
    assert "STUN XOR-mapped address bytes" in out and "(STUN)" in out


def test_little_endian_ipv4_is_found(tmp_path, run):
    """Some protocols (Lustre's LNet, for one) store IPv4 addresses lowest byte first."""
    packed = bytes(int(x) for x in CLIENT.split("."))
    payload = b"\x00" * 8 + packed[::-1] + b"\x00" * 8
    cap = Capture()
    cap.add(ethernet(ipv4(SERVER, CLIENT, 6, tcp(SERVER, CLIENT, 988, 1022, payload))))
    status, out, _ = run(cap.write_pcap(tmp_path / "le.pcap"))
    assert status == 1
    assert "packet 1, byte 62" in out and "reverse (little-endian) order" in out


def test_hardware_address_holding_the_ipv4_address_is_reported(tmp_path, run):
    docker_mac = b"\x02\x42" + bytes(int(x) for x in CLIENT.split("."))
    frame = ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 1, 2)), src=docker_mac)
    cap = Capture()
    cap.add(frame)
    status, out, _ = run(cap.write_pcap(tmp_path / "docker.pcap"))
    assert status == 1
    assert "packet 1, byte 8" in out and "Ethernet source address" in out
