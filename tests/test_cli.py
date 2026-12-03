"""The command line: the log and capture pair, file safety, map files, the report."""

from __future__ import annotations

import os
import stat
import subprocess
import sys

from pcapgen import CLIENT, ROUTER, standard_pair

from flowmask import cli


def test_log_and_capture_share_one_mapping(tmp_path, run):
    log, pcap = standard_pair(tmp_path)
    status, out, err = run(log, pcap)
    assert status == 0, out + err
    masked_log = (tmp_path / "phone.masked.txt").read_text()
    masked_pcap = (tmp_path / "phone.masked.pcap").read_bytes()
    assert CLIENT not in masked_log
    assert "198.51.100.1" in masked_log  # the client's dummy
    assert bytes([198, 51, 100, 1]) in masked_pcap  # the same dummy in the packets
    assert bytes([192, 0, 2, 10]) not in masked_pcap
    assert "clients found: 2 (2 IPv4, 0 IPv6)" in out
    assert "leftovers: none" in out
    assert CLIENT not in out and ROUTER not in out
    for path in (tmp_path / "phone.masked.txt", tmp_path / "phone.masked.pcap"):
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_log_alone_and_capture_alone_give_the_same_dummies(tmp_path, run):
    log, pcap = standard_pair(tmp_path)
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    run(log, "-o", tmp_path / "a")
    run(pcap, "-o", tmp_path / "b")
    assert "198.51.100.1" in (tmp_path / "a" / "phone.masked.txt").read_text()
    assert bytes([198, 51, 100, 1]) in (tmp_path / "b" / "phone.masked.pcap").read_bytes()


def test_never_overwrites(tmp_path, run):
    log, pcap = standard_pair(tmp_path)
    (tmp_path / "phone.masked.pcap").write_bytes(b"keep")
    status, _, err = run(log, pcap)
    assert status == 2
    assert "already exists" in err
    assert (tmp_path / "phone.masked.pcap").read_bytes() == b"keep"
    assert not (tmp_path / "phone.masked.txt").exists()  # nothing written at all


def test_refuses_an_output_that_is_an_input(tmp_path, run):
    log, _ = standard_pair(tmp_path)
    masked = tmp_path / "phone.masked.txt"
    masked.write_text("x")
    status, _, err = run(log, masked)  # phone.txt would be written over phone.masked.txt
    assert status == 2 and "already exists" in err
    assert masked.read_text() == "x"


def test_an_already_masked_file_can_be_masked_again(tmp_path, run):
    log, _ = standard_pair(tmp_path)
    run(log)
    status, out, _ = run(tmp_path / "phone.masked.txt")
    assert status == 0 and (tmp_path / "phone.masked.masked.txt").exists()
    assert "clients found: 0" in out


def test_map_out_and_map_in(tmp_path, run):
    log, pcap = standard_pair(tmp_path)
    saved = tmp_path / "run.map.json"
    status, out, err = run(log, "--map-out", saved)
    assert status == 0
    assert "real client addresses" in err and stat.S_IMODE(os.stat(saved).st_mode) == 0o600
    (tmp_path / "later").mkdir()
    status, out, err = run(pcap, "--map-in", saved, "-o", tmp_path / "later")
    assert status == 0
    assert "real client addresses" in err and "pairs reused from --map-in" in out
    status, _, err = run(pcap, "--map-out", saved)
    assert status == 2 and "already exists" in err


def test_too_many_clients(tmp_path, run):
    log = tmp_path / "many.txt"
    log.write_text("".join(f"10.0.{i // 256}.{i % 256}\n" for i in range(800)))
    status, _, err = run(log, client_nets=False)
    assert status == 2 and "--dummy-net" in err
    status, out, _ = run(log, "--dummy-net", "198.18.0.0/15", client_nets=False)
    assert status == 0 and "800 addresses replaced" in out


def test_help_says_what_is_kept():
    text = cli.build_parser().format_help()
    for word in ("hardware (MAC) addresses", "domain", "server addresses", "packet contents"):
        assert word in text


def test_runs_as_a_module(tmp_path):
    log, _ = standard_pair(tmp_path)
    result = subprocess.run(
        [sys.executable, "-m", "flowmask", "--client-net", "192.0.2.0/24", str(log)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "leftovers: none" in result.stdout
