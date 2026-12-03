"""Which addresses are clients, how dummies are handed out, and map files.

The default client ranges are private and local ranges, so a few private
literals (from RFC 1918, RFC 6598 and RFC 4193 examples) appear here. They are
standard example values, not addresses from any real network.
"""

from __future__ import annotations

import ipaddress
import json
import os
import stat

import pytest

from flowmask.addresses import Mapping, MappingError, parse_net

ip = ipaddress.ip_address


def test_default_client_ranges():
    m = Mapping()
    for text in [
        "10.1.2.3",
        "172.16.0.9",
        "192.168.1.20",
        "100.64.0.1",
        "169.254.1.1",
        "127.0.0.1",
        "fd00::1",
        "fe80::1",
        "::1",
        "::ffff:10.1.2.3",
    ]:
        assert m.is_client(ip(text)), text
    for text in [
        "192.0.2.10",
        "198.51.100.1",
        "2001:db8::1",
        "224.0.0.251",
        "ff02::1",
        "255.255.255.255",
        "0.0.0.0",
        "::",
        "172.32.0.1",
    ]:
        assert not m.is_client(ip(text)), text


def test_client_net_replaces_default():
    m = Mapping(client_nets=[parse_net("192.0.2.0/24")])
    assert m.is_client(ip("192.0.2.7"))
    assert not m.is_client(ip("10.0.0.1"))


def test_dummies_in_order_of_first_appearance_skipping_seen():
    m = Mapping()
    for text in ["10.0.0.9", "192.0.2.1", "10.0.0.3", "10.0.0.9", "fd00::5"]:
        m.observe(ip(text))
    m.assign()
    # 192.0.2.1 appears in the input, so no dummy may equal it.
    assert m.pairs[ip("10.0.0.9")] == ip("192.0.2.2")
    assert m.pairs[ip("10.0.0.3")] == ip("192.0.2.3")
    assert m.pairs[ip("fd00::5")] == ip("2001:db8::1")
    assert m.clients == [ip("10.0.0.9"), ip("10.0.0.3"), ip("fd00::5")]


def test_pool_moves_on_through_the_three_ranges():
    m = Mapping()
    for i in range(300):
        m.observe(ipaddress.IPv4Address(0x0A000000 + i))
    m.assign()
    dummies = list(m.pairs.values())
    assert dummies[0] == ip("192.0.2.1")
    assert dummies[253] == ip("192.0.2.254")
    assert dummies[254] == ip("198.51.100.1")  # .0 and .255 are never handed out


def test_too_many_clients_stops_and_says_so():
    m = Mapping()
    for i in range(763):
        m.observe(ipaddress.IPv4Address(0x0A000000 + i))
    with pytest.raises(MappingError, match="763 IPv4 clients .* only 762 are free"):
        m.assign()


def test_dummy_net_gives_more_room():
    m = Mapping(dummy_nets_v4=[parse_net("198.18.0.0/15")])
    for i in range(1000):
        m.observe(ipaddress.IPv4Address(0x0A000000 + i))
    m.assign()
    assert len(set(m.pairs.values())) == 1000


def test_pool_skips_client_ranges():
    m = Mapping(client_nets=[parse_net("192.0.2.0/24")])
    m.observe(ip("192.0.2.10"))
    m.assign()
    assert m.pairs[ip("192.0.2.10")] == ip("198.51.100.1")


def test_ipv4_mapped_is_mapped_as_ipv4():
    m = Mapping()
    m.observe(ip("::ffff:10.0.0.5"))
    m.assign()
    assert m.clients == [ip("10.0.0.5")]
    assert m.dummy_for(ip("::ffff:10.0.0.5")) == ip("::ffff:192.0.2.1")


def test_map_save_and_load(tmp_path):
    m = Mapping()
    m.observe(ip("10.0.0.5"))
    m.assign()
    path = tmp_path / "run.map.json"
    m.save(path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    data = json.loads(path.read_text())
    assert data["map"] == {"10.0.0.5": "192.0.2.1"} and "real" in data["warning"]
    with pytest.raises(MappingError, match="already exists"):
        m.save(path)

    again = Mapping()
    again.load(path)
    again.observe(ip("10.0.0.6"))
    again.observe(ip("10.0.0.5"))
    again.assign()
    assert again.pairs[ip("10.0.0.5")] == ip("192.0.2.1")
    assert again.pairs[ip("10.0.0.6")] == ip("192.0.2.2")


def test_bad_map_files(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("not json")
    with pytest.raises(MappingError, match="not a flowmask map"):
        Mapping().load(bad)
    bad.write_text(
        json.dumps(
            {
                "format": "flowmask-map",
                "version": 1,
                "map": {"10.0.0.1": "192.0.2.1", "10.0.0.2": "192.0.2.1"},
            }
        )
    )
    with pytest.raises(MappingError, match="used twice"):
        Mapping().load(bad)
