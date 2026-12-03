"""The README's before-and-after pictures are flowmask's current output."""

from __future__ import annotations

import importlib.util
import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "make_examples.py"
spec = importlib.util.spec_from_file_location("make_examples", SCRIPT)
examples = importlib.util.module_from_spec(spec)
sys.modules["make_examples"] = examples
spec.loader.exec_module(examples)


def test_pictures_are_up_to_date(tmp_path):
    stale = []
    for path in examples.build(tmp_path):
        committed = ROOT / "docs" / "screenshots" / path.name
        if not committed.exists() or committed.read_text() != path.read_text():
            stale.append(path.name)
    assert not stale, f"run: python scripts/make_examples.py docs/screenshots ({stale})"


def test_pictures_hold_only_private_and_documentation_addresses():
    """No real public address: clients are private, servers and dummies documentation."""
    doc = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
    for path in (ROOT / "docs" / "screenshots").glob("*.svg"):
        for found in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", path.read_text()):
            address = ipaddress.ip_address(found)
            assert (
                address.is_private
                or address.is_multicast
                or address.is_unspecified
                or str(address) == "255.255.255.255"
                or any(address in net for net in doc)
            ), (path.name, found)
