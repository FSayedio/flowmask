"""Text: every address form, word boundaries, and tables that stay aligned."""

from __future__ import annotations

import ipaddress

from flowmask.addresses import Mapping, parse_net
from flowmask.text import mask_text, observe_text, tokens


def mapping_for(text: str, dummies: dict[str, str] | None = None) -> Mapping:
    m = Mapping(
        client_nets=[parse_net("192.0.2.0/24"), parse_net("2001:db8:1::/48")],
        dummy_nets_v4=[parse_net("203.0.113.0/24")],
        dummy_nets_v6=[parse_net("2001:db8:aaaa::/48")],
    )
    for real, dummy in (dummies or {}).items():
        m.pairs[ipaddress.ip_address(real)] = ipaddress.ip_address(dummy)
    observe_text(text, m)
    m.assign()
    return m


def mask(text: str, dummies: dict[str, str] | None = None) -> str:
    return mask_text(text, mapping_for(text, dummies))[0]


def test_forms():
    text = (
        "a 192.0.2.10 b 192.0.2.10:443 c tcpdump IP 192.0.2.10.51000 > 198.51.100.2.443:\n"
        "d [2001:db8:1::10]:443 e fe80::1 f 2001:db8:1::10%en0 g ::ffff:192.0.2.10\n"
        "h 10.2.0.192.in-addr.arpa i 2001:DB8:1:0:0:0:0:10\n"
    )
    out = mask(text, {"192.0.2.10": "203.0.113.99", "2001:db8:1::10": "2001:db8:aaaa::1"})
    assert out == (
        "a 203.0.113.99 b 203.0.113.99:443 c tcpdump IP 203.0.113.99.51000 > 198.51.100.2.443:\n"
        "d [2001:db8:aaaa::1]:443 e fe80::1 f 2001:db8:aaaa::1%en0 g ::ffff:203.0.113.99\n"
        "h 99.113.0.203.in-addr.arpa i 2001:db8:aaaa::1\n"
    )


def test_ip6_arpa_name():
    real = ipaddress.IPv6Address("2001:db8:1::10")
    name = ".".join(reversed(f"{int(real):032x}")) + ".ip6.arpa"
    out = mask(f"PTR {name}?", {"2001:db8:1::10": "2001:db8:aaaa::1"})
    dummy = ipaddress.IPv6Address("2001:db8:aaaa::1")
    assert out == "PTR " + ".".join(reversed(f"{int(dummy):032x}")) + ".ip6.arpa?"


def test_word_boundaries():
    m = mapping_for("", {"192.0.2.1": "203.0.113.50"})
    line = "192.0.2.12 x192.0.2.1 1.192.0.2.1 v1.192.0.2.1.5 192.0.2.1a 192.0.2.1."
    found = [str(t.address) for t in tokens(line)]
    assert "192.0.2.1" in found  # the last one, before a full stop
    out, count, _ = mask_text(line, m)
    assert out == "192.0.2.12 x192.0.2.1 1.192.0.2.1 v1.192.0.2.1.5 192.0.2.1a 203.0.113.50."
    assert count == 1


def test_times_and_hardware_addresses_are_not_addresses():
    line = "14:03:20 02:00:00:00:00:10 aa:bb:cc:dd:ee:ff dead:beef"
    assert list(tokens(line)) == []


def test_opticflow_table_stays_aligned_when_dummy_is_longer():
    text = (
        "╭─ 14:03:20 · 192.0.2.7 · 2 of 2 flows ──────────────╮\n"
        "   AGE │ CLIENT IP        PORT │ SERVER IP        PORT │ L4\n"
        " ──────┼───────────────────────┼───────────────────────┼──────\n"
        "×    2 │ 192.0.2.123     51000 │ 192.0.2.1          53 │ UDP\n"
        "     4 │ 192.0.2.123     50444 │ 198.51.100.20     443 │ UDP\n"
        "     5 │ 2001:db8:1::77  50445 │ 2001:db8:ffff::9  443 │ TCP\n"
    )
    out = mask(
        text,
        {
            "192.0.2.123": "203.0.113.100",
            "192.0.2.7": "203.0.113.1",
            "192.0.2.1": "203.0.113.2",
            "2001:db8:1::77": "2001:db8:aaaa::1",
        },
    )
    lines = out.splitlines()
    assert lines[0] == "╭─ 14:03:20 · 203.0.113.1 · 2 of 2 flows ────────────╮"
    assert len(lines[0]) == len(text.splitlines()[0])
    # Every row's column dividers line up with the header's.
    dividers = [[i for i, ch in enumerate(line) if ch in "│┼"] for line in lines[1:]]
    assert all(d == dividers[0] for d in dividers), "\n" + out
    assert "203.0.113.100    51000" in out
    assert "2001:db8:aaaa::1 50445" in out


def test_table_shrinks_into_padding_when_dummy_is_shorter():
    text = "CLIENT           SERVER\n192.0.2.123:5001 198.51.100.2:443\n192.0.2.12:5002  x\n"
    out = mask(text, {"192.0.2.123": "203.0.113.1", "192.0.2.12": "203.0.113.2"})
    # The second row's address grew by one: its padding shrinks, x stays under SERVER.
    assert out == "CLIENT           SERVER\n203.0.113.1:5001 198.51.100.2:443\n203.0.113.2:5002 x\n"


def test_table_widens_when_padding_is_too_short():
    text = "CLIENT    PORT\n192.0.2.1 5000\n192.0.2.2 6000\n"
    out = mask(text, {"192.0.2.1": "203.0.113.100", "192.0.2.2": "203.0.113.2"})
    assert out == "CLIENT        PORT\n203.0.113.100 5000\n203.0.113.2   6000\n"


def test_right_aligned_column():
    text = "      ADDRESS N\n    192.0.2.1 1\n  192.0.2.123 2\n"
    out = mask(text, {"192.0.2.1": "203.0.113.100", "192.0.2.123": "203.0.113.2"})
    assert out == "      ADDRESS N\n203.0.113.100 1\n  203.0.113.2 2\n"


def test_free_text_is_not_padded():
    out = mask("device 192.0.2.123 · from x\n", {"192.0.2.123": "203.0.113.1"})
    assert out == "device 203.0.113.1 · from x\n"


def test_line_endings_and_undecodable_bytes_survive():
    raw = b"a 192.0.2.10\r\nb \xff\xfe 192.0.2.10\nlast"
    text = raw.decode("utf-8", "surrogateescape")
    out = mask(text, {"192.0.2.10": "203.0.113.9"})
    assert (
        out.encode("utf-8", "surrogateescape") == b"a 203.0.113.9\r\nb \xff\xfe 203.0.113.9\nlast"
    )


def test_flowreel_list_style_table():
    text = (
        "CLIENT IP      PORT  SERVER IP        PORT  L4   APPLICATION\n"
        "192.0.2.10     51000 198.51.100.20    443   TCP  TLS\n"
        "192.0.2.200    51001 203.0.113.5      443   UDP  QUIC\n"
    )
    out = mask(text, {"192.0.2.10": "203.0.113.100", "192.0.2.200": "203.0.113.101"})
    assert out == (
        "CLIENT IP      PORT  SERVER IP        PORT  L4   APPLICATION\n"
        "203.0.113.100  51000 198.51.100.20    443   TCP  TLS\n"
        "203.0.113.101  51001 203.0.113.5      443   UDP  QUIC\n"
    )
