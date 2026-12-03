"""Device names: learned from packets, replaced with same-length dummies, verified."""

from __future__ import annotations

import json

from checksums import check_frame
from conftest import changed_offsets, read_pcap
from pcapgen import (
    CLIENT,
    MAC_CLIENT,
    SERVER,
    Capture,
    dhcp_request,
    ethernet,
    ipv4,
    mdns_announce,
    nbns_register,
    tcp,
    udp,
)

from flowmask import names

HOST = "lab-laptop"  # learned from mDNS, DHCP and NetBIOS (one name, any case)
INSTANCE = "Lab Laptop"  # a service instance name the device announces
MDNS = "224.0.0.251"


def name_capture(tmp_path, extra=()):
    cap = Capture()
    # 1. The device announces itself over mDNS: its host name and a service.
    announce = mdns_announce(HOST, CLIENT, instance=INSTANCE)
    cap.add(ethernet(ipv4(CLIENT, MDNS, 17, udp(CLIENT, MDNS, 5353, 5353, announce))))
    # 2. It asks DHCP for an address, giving its host name and FQDN.
    request = dhcp_request(MAC_CLIENT, HOST, fqdn=f"{HOST}.home.example")
    bcast = "255.255.255.255"
    cap.add(ethernet(ipv4("0.0.0.0", bcast, 17, udp("0.0.0.0", bcast, 68, 67, request))))
    # 3. It registers its NetBIOS name, and its workgroup (a group name: not learned).
    for name, group in ((HOST, False), ("labgroup", True)):
        nbns = nbns_register(name, CLIENT, group=group)
        cap.add(
            ethernet(ipv4(CLIENT, "192.0.2.255", 17, udp(CLIENT, "192.0.2.255", 137, 137, nbns)))
        )
    # 4. The name in other traffic: plain text, upper case, and UTF-16.
    payload = (
        f"GET / HTTP/1.1\r\nHost: {HOST}.local\r\nX-From: {HOST.upper()}\r\n\r\n".encode()
        + INSTANCE.encode("utf-16-le")
    )
    cap.add(ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 50000, 80, payload))))
    for frame in extra:
        cap.add(frame)
    return cap


def masked_frames(path):
    return [frame for frame, _ in read_pcap(path)[1]]


def test_names_are_learned_and_replaced_everywhere(tmp_path, run):
    cap = name_capture(tmp_path)
    source = cap.write_pcap(tmp_path / "n.pcap")
    status, out, err = run(source, "--allow-leftovers")
    assert status == 0, out + err
    assert "device names found: 2" in out  # lab-laptop and "Lab Laptop"; not the workgroup
    masked = (tmp_path / "n.masked.pcap").read_bytes()
    assert len(masked) == source.stat().st_size
    for form in (HOST.encode(), HOST.upper().encode(), INSTANCE.encode("utf-16-le")):
        assert form.lower() not in masked.lower()
    assert names.netbios_encode(HOST.encode()) not in masked
    assert names.netbios_encode(b"LABGROUP") in masked  # the workgroup is kept
    assert b"device1xxx" in masked and b"DEVICE1XXX" in masked  # case kept
    # Every checksum that was right is still right.
    for frame in masked_frames(tmp_path / "n.masked.pcap"):
        assert all(check_frame(frame, 1).values()), check_frame(frame, 1)
    # The report never shows a real name.
    assert HOST not in out.lower() and INSTANCE.lower() not in out.lower()
    assert "device name masked" not in out  # no name is left


def test_only_name_and_address_bytes_change(tmp_path, run):
    cap = name_capture(tmp_path)
    source = cap.write_pcap(tmp_path / "n.pcap")
    run(source, "--allow-leftovers")
    before = masked_frames(source)
    after = masked_frames(tmp_path / "n.masked.pcap")
    http = before[-1]
    changed = changed_offsets(http, after[-1])
    start = http.index(b"Host: ") + 6
    assert set(range(start, start + len(HOST))) <= set(changed)
    assert http[http.index(b".local") :][:6] == after[-1][http.index(b".local") :][:6]


def test_short_and_generic_names_are_left_and_counted(tmp_path, run):
    cap = Capture()
    for host in ("tv", "iPhone", "1234"):
        frame = mdns_announce(host, CLIENT)
        cap.add(ethernet(ipv4(CLIENT, MDNS, 17, udp(CLIENT, MDNS, 5353, 5353, frame))))
    status, out, _ = run(cap.write_pcap(tmp_path / "s.pcap"), "--allow-leftovers")
    assert "device names found: 0; 3 more left as they are" in out


def test_name_in_a_later_fragment_is_left_and_reported_by_dummy(tmp_path, run):
    fragment = ethernet(ipv4(CLIENT, SERVER, 17, b"....from lab-laptop....", frag=0x0010))
    cap = name_capture(tmp_path, extra=[fragment])
    status, out, _ = run(cap.write_pcap(tmp_path / "f.pcap"))
    assert status == 1
    line = next(line for line in out.splitlines() if "device name masked" in line)
    assert "the device name masked as device1xxx" in line and "IPv4 fragment data" in line
    assert HOST not in line


def test_keep_names_leaves_them(tmp_path, run):
    source = name_capture(tmp_path).write_pcap(tmp_path / "n.pcap")
    status, out, _ = run(source, "--allow-leftovers", "--keep-names")
    assert "device names: kept (--keep-names)" in out
    assert HOST.encode() in (tmp_path / "n.masked.pcap").read_bytes()


def test_given_name_and_text_log_share_the_mapping(tmp_path, run):
    log = tmp_path / "n.txt"
    log.write_text(f"│ {HOST:<12} │ 1 │\n│ nas-box      │ 2 │\nseen Lab-Laptop and nas-box\n")
    source = name_capture(tmp_path).write_pcap(tmp_path / "n.pcap")
    status, out, _ = run(log, source, "--device-name", "nas-box", "--allow-leftovers")
    text = (tmp_path / "n.masked.txt").read_text()
    lines = text.splitlines()
    # Given names are numbered first; dummies keep the length, so the table stays aligned.
    assert lines == [
        "│ device2xxx   │ 1 │",
        "│ device1      │ 2 │",
        "seen device2xxx and device1",
    ]
    assert "0 addresses replaced on 0 lines, 4 device names replaced" in out


def test_map_file_keeps_name_numbers(tmp_path, run):
    source = name_capture(tmp_path).write_pcap(tmp_path / "n.pcap")
    run(source, "--allow-leftovers", "--map-out", tmp_path / "m.json")
    data = json.loads((tmp_path / "m.json").read_text())
    assert data["version"] == 2
    assert [e["dummy"] for e in data["names"]] == ["device1xxx", "device2xxx"]
    other = tmp_path / "later"
    other.mkdir()
    log = other / "l.txt"
    log.write_text("Lab Laptop\n")
    run(log, "--map-in", tmp_path / "m.json")
    assert (other / "l.masked.txt").read_text() == "device2xxx\n"


def test_dummies_have_the_exact_length():
    for index in (1, 9, 10, 99, 100, 5000):
        for length in range(2, 40):
            assert len(names.dummy_name(index, length)) == length
    assert names.dummy_name(1, 10) == "device1xxx"
    assert names.dummy_name(12, 4) == "d12x"


def test_netbios_encoding_round_trip():
    raw = b"LAB-LAPTOP".ljust(15) + b"\x20"
    assert names.netbios_decode(names.netbios_encode(raw)) == (b"LAB-LAPTOP", 0x20)


def test_pcapng_name_records_and_comments_are_masked(tmp_path, run):
    cap = name_capture(tmp_path)
    cap.packets[-1].comment = f"from {HOST}"
    source = cap.write_pcapng(tmp_path / "n.pcapng", names={CLIENT: f"{HOST}.local"})
    status, out, err = run(source, "--allow-leftovers")
    assert status == 0, out + err
    masked = (tmp_path / "n.masked.pcapng").read_bytes()
    assert len(masked) == source.stat().st_size
    assert HOST.encode() not in masked.lower()
    assert b"device1xxx.local\0" in masked
    assert "2 device names replaced in file metadata" in out


def test_netbios_datagram_source_name_and_its_15_character_form(tmp_path, run):
    from pcapgen import nbdgm

    long_name = "lab-workstation-07"  # NetBIOS keeps "LAB-WORKSTATION"
    announce = b"\xffSMB%" + long_name[:15].upper().encode().ljust(16, b"\0")
    frame = nbdgm(long_name, CLIENT, announce)
    cap = Capture()
    cap.add(ethernet(ipv4(CLIENT, "192.0.2.255", 17, udp(CLIENT, "192.0.2.255", 138, 138, frame))))
    log = tmp_path / "d.txt"
    log.write_text(f"{long_name} {long_name[:15]}\n")
    status, out, err = run(
        log, cap.write_pcap(tmp_path / "d.pcap"), "--device-name", long_name, "--allow-leftovers"
    )
    assert status == 0, out + err
    assert "device names found: 1" in out  # LAB-WORKSTATION is the same device
    assert "device name masked" not in out
    masked = (tmp_path / "d.masked.pcap").read_bytes()
    assert b"LAB-WORKSTATION" not in masked and b"DEVICE1XXXXXXXX\0" in masked
    assert names.netbios_encode(b"LAB-WORKSTATION") not in masked
    assert (tmp_path / "d.masked.txt").read_text() == "device1xxxxxxxxxxx device1xxxxxxxx\n"
    for frame in masked_frames(tmp_path / "d.masked.pcap"):
        assert all(check_frame(frame, 1).values())


def test_datagram_source_name_is_learned(tmp_path, run):
    from pcapgen import nbdgm

    cap = Capture()
    frame = nbdgm("lab-printer", CLIENT)
    cap.add(ethernet(ipv4(CLIENT, "192.0.2.255", 17, udp(CLIENT, "192.0.2.255", 138, 138, frame))))
    status, out, _ = run(cap.write_pcap(tmp_path / "g.pcap"), "--allow-leftovers")
    assert "device names found: 1" in out  # the workgroup (suffix 0x1D) is not a device
    assert names.netbios_encode(b"LAB-PRINTER") not in (tmp_path / "g.masked.pcap").read_bytes()


def test_a_cut_name_learned_first_keeps_one_dummy_in_every_form():
    masker = names.NameMasker([(b"LAB-WORKSTATION", 1), (b"lab-workstation-07", 2)])
    data = b"x LAB-WORKSTATION y " + names.netbios_encode(b"LAB-WORKSTATION")
    masked = bytearray(data)
    masker.mask_bytes(masked)
    assert masked == b"x DEVICE1XXXXXXXX y " + names.netbios_encode(b"DEVICE1XXXXXXXX")
    assert masker.mask_text("lab-workstation")[0] == "device1xxxxxxxx"


def test_summaries_always_count_device_names_unless_kept(tmp_path, run):
    from pcapgen import standard_pair

    text, capture = standard_pair(tmp_path, "plain")  # no device names in it
    status, out, _ = run(text, capture)
    assert status == 0, out
    assert "device names found: 0" in out
    assert "on 6 lines, 0 device names replaced" in out
    assert "addresses replaced, 0 device names replaced, " in out
    kept = tmp_path / "kept"
    kept.mkdir()
    status, out, _ = run(text, capture, "--keep-names", "-o", kept)
    assert "device names: kept (--keep-names)" in out and "device name" not in out.split("\n", 3)[3]
