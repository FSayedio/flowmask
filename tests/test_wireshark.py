"""Masked captures open cleanly in Wireshark: no checksum error or malformed packet that the
original did not have. Needs tshark; skipped without it (CI installs it on Linux)."""

from __future__ import annotations

import shutil

import pytest
from pcapgen import CLIENT, SERVER, Capture, ethernet, ipv4, tcp
from test_packets import v4_frames, v6_frames
from test_roundtrip import roundtrip

TSHARK = shutil.which("tshark")
pytestmark = pytest.mark.skipif(TSHARK is None, reason="tshark is not installed")


def test_no_new_checksum_errors_in_wireshark(tmp_path, run):
    cap = Capture()
    frames = v4_frames() + v6_frames()
    for frame in frames:
        cap.add(frame)
    for frame in frames:  # the same packets, cut short at a few lengths
        for cut in (38, 54, 60):
            if cut < len(frame):
                cap.add(frame, caplen=cut)
    # one packet that was already wrong, as with checksum offloading
    cap.add(ethernet(ipv4(CLIENT, SERVER, 6, tcp(CLIENT, SERVER, 1, 2, b"z", csum=0x1234))))
    source = cap.write_pcap(tmp_path / "w.pcap")
    status, out, err = run(source, "--allow-leftovers")
    assert status == 0, out + err
    before = roundtrip.tshark_problems(TSHARK, source)
    after = roundtrip.tshark_problems(TSHARK, tmp_path / "w.masked.pcap")
    assert before["bad checksum"] == {len(cap.packets)}, before
    assert after == before
