"""scripts/roundtrip_check.py: matching flows across the mapping, without nDPI."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "roundtrip_check.py"
spec = importlib.util.spec_from_file_location("roundtrip_check", SCRIPT)
roundtrip = importlib.util.module_from_spec(spec)
sys.modules["roundtrip_check"] = roundtrip  # dataclasses look the module up
spec.loader.exec_module(roundtrip)

HEADER = (
    "#flow_id|protocol|first_seen|last_seen|duration|src_ip|src_port|dst_ip|dst_port|"
    "ndpi_proto_num|ndpi_proto|server_name_sni|c_to_s_pkts|c_to_s_bytes|s_to_c_pkts|s_to_c_bytes"
)


def csv(*rows: str) -> str:
    return "\n".join([HEADER, *rows]) + "\n"


MAPPING = {"192.0.2.10": "198.51.100.1"}


def test_flows_match_by_translated_address_not_by_order_or_id():
    original = roundtrip.parse_ndpi_csv(
        csv(
            "0|6|1.0|2.0|1.0|192.0.2.10|5000|203.0.113.5|443|91|TLS|www.example|3|300|4|4000",
            "1|17|1.5|1.6|0.1|192.0.2.10|5001|203.0.113.1|53|5|DNS|www.example|1|70|1|90",
        )
    )
    masked = roundtrip.parse_ndpi_csv(
        csv(
            "7|17|1.5|1.6|0.1|198.51.100.1|5001|203.0.113.1|53|5|DNS|www.example|1|70|1|90",
            "3|6|1.0|2.0|1.0|198.51.100.1|5000|203.0.113.5|443|91|TLS|www.example|3|300|4|4000",
        )
    )
    result = roundtrip.compare(original, masked, MAPPING)
    assert result.matched == 2
    assert not result.differences and not result.only_original and not result.only_masked


def test_differences_and_missing_flows_are_reported_with_dummies():
    original = roundtrip.parse_ndpi_csv(
        csv(
            "0|6|1.0|2.0|1.0|192.0.2.10|5000|203.0.113.5|443|91|TLS|www.example|3|300|4|4000",
            "1|6|1.0|2.0|1.0|192.0.2.10|5002|203.0.113.6|443|91|TLS||1|60|1|60",
        )
    )
    masked = roundtrip.parse_ndpi_csv(
        csv(
            "0|6|1.0|2.0|1.0|203.0.113.5|443|198.51.100.1|5000|7|HTTP|www.example|4|4000|3|300",
        )
    )
    result = roundtrip.compare(original, masked, MAPPING)
    fields = {field for _, field, _, _ in result.differences}
    assert {"client side", "app", "up_pkts", "up_bytes"} <= fields
    assert len(result.only_original) == 1
    assert result.only_original[0].src == ("198.51.100.1", 5002)  # shown by its dummy


def test_flowreel_direction_comparison():
    before = (
        "START     CLIENT                   SERVER                   L4    APPLICATION   BYTES\n"
        "00:00.0   192.0.2.10:51000         203.0.113.1:53           UDP   DNS           158 B  x\n"
        "00:00.0   192.0.2.10:6000          203.0.113.9:7000         UDP   Unknown       10 B\n"
    )
    after = (
        "START     CLIENT                   SERVER                   L4    APPLICATION   BYTES\n"
        "00:00.0   198.51.100.1:51000       203.0.113.1:53           UDP   DNS           158 B  x\n"
        "00:00.0   203.0.113.9:7000         198.51.100.1:6000        UDP   Unknown       10 B\n"
    )
    compared, turned = roundtrip.compare_directions(before, after, MAPPING)
    assert compared == 2
    assert turned == [("UDP", ("198.51.100.1", 6000), ("203.0.113.9", 7000))]


def test_address_kinds_explain_without_naming():
    assert roundtrip.address_kind("192.0.2.10") == "private"  # documentation is "private" to Python
    assert roundtrip.address_kind("100.64.0.1").startswith("shared")
    assert roundtrip.address_kind("8.8.8.8") == "public"


def test_ipv6_spelled_differently_still_matches():
    original = roundtrip.parse_ndpi_csv(
        csv("0|6|1.0|2.0|1.0|2001:db8:1::10|5000|2001:db8:ffff:0:0:0:0:25|443|91|TLS||1|1|1|1")
    )
    masked = roundtrip.parse_ndpi_csv(
        csv("0|6|1.0|2.0|1.0|2001:db8::1|5000|2001:db8:ffff::25|443|91|TLS||1|1|1|1")
    )
    result = roundtrip.compare(original, masked, {"2001:db8:1::10": "2001:db8::1"})
    assert result.matched == 1 and not result.only_original and not result.differences


def test_device_names_are_translated_before_comparing():
    original = roundtrip.parse_ndpi_csv(
        csv("0|17|1.0|1.1|0.1|192.0.2.10|138|192.0.2.255|138|10|NetBIOS|LAB-LAPTOP|1|200|0|0")
    )
    masked = roundtrip.parse_ndpi_csv(
        csv("0|17|1.0|1.1|0.1|198.51.100.1|138|192.0.2.255|138|10|NetBIOS|DEVICE1XXX|1|200|0|0")
    )
    names = roundtrip.name_masker([{"name": "lab-laptop", "dummy": "device1xxx"}])
    result = roundtrip.compare(original, masked, MAPPING, names)
    assert result.matched == 1 and not result.differences
    unnamed = roundtrip.compare(original, masked, MAPPING)
    assert [field for _, field, _, _ in unnamed.differences] == ["name"]


def test_names_translate_by_bytes_as_in_the_capture():
    name = "Lab’s Mac"  # the apostrophe is 3 bytes: the dummy matches 11 bytes, not 9 characters
    original = roundtrip.parse_ndpi_csv(
        csv(
            f"0|17|1.0|1.1|0.1|192.0.2.10|5353|224.0.0.251|5353|8|MDNS|{name}._odisk._tcp.local|1|1|0|0"
        )
    )
    masked = roundtrip.parse_ndpi_csv(
        csv(
            "0|17|1.0|1.1|0.1|198.51.100.1|5353|224.0.0.251|5353|8|MDNS|device1xxxx._odisk._tcp.local|1|1|0|0"
        )
    )
    names = roundtrip.name_masker([{"name": name, "dummy": "device1xxxx"}])
    assert not roundtrip.compare(original, masked, MAPPING, names).differences
