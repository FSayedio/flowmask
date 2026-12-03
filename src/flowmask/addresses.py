"""Which addresses are clients, and the one mapping from real to dummy addresses.

A run builds the mapping in two steps. First every input is scanned and each
address seen is passed to ``Mapping.observe``, which remembers clients in order
of first appearance and every other address so that no dummy can equal one of
them. Then ``Mapping.assign`` hands out dummy addresses in that order.

Device names are kept in the same mapping, numbered in order of first
appearance; a name's dummy follows from its number and length (see names.py).
"""

from __future__ import annotations

import ipaddress
import json
import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from flowmask.names import NameMasker, acceptable, dummy_name

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Private and local ranges: the default answer to "which addresses are clients".
DEFAULT_CLIENT_NETS = (
    "10.0.0.0/8",  # private (RFC 1918)
    "172.16.0.0/12",  # private (RFC 1918)
    "192.168.0.0/16",  # private (RFC 1918)
    "100.64.0.0/10",  # shared address space, carrier-grade NAT (RFC 6598)
    "169.254.0.0/16",  # link-local (RFC 3927)
    "127.0.0.0/8",  # loopback
    "fc00::/7",  # unique local (RFC 4193)
    "fe80::/10",  # link-local
    "::1/128",  # loopback
)

# Ranges reserved for documentation: where dummy addresses come from.
DOC_NETS_V4 = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")  # RFC 5737
DOC_NETS_V6 = ("2001:db8::/32",)  # RFC 3849

MAP_FORMAT = "flowmask-map"
MAP_VERSION = 2  # 2 added device names; version 1 files are still read
MAP_WARNING = "This file contains real client addresses and device names. Keep it private."


class MappingError(Exception):
    """The mapping cannot be built. The message says why."""


def parse_net(text: str) -> IPNetwork:
    try:
        return ipaddress.ip_network(text.strip(), strict=False)
    except ValueError:
        raise MappingError(f"{text!r} is not an address range such as 10.0.0.0/8") from None


def _never_client(address: IPAddress) -> bool:
    """Addresses that name no single device: never treated as a client."""
    if address.is_multicast or address.is_unspecified:
        return True
    return address.version == 4 and address == ipaddress.IPv4Address("255.255.255.255")


def unmap(address: IPAddress) -> IPAddress:
    """An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is judged and mapped as a.b.c.d."""
    if address.version == 6 and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


class Pool:
    """Dummy addresses of one family, in order, skipping any that are taken."""

    def __init__(self, nets: Iterable[IPNetwork]) -> None:
        self.nets = list(nets)

    def size(self) -> int:
        return sum(self._usable(net) for net in self.nets)

    @staticmethod
    def _usable(net: IPNetwork) -> int:
        count = net.num_addresses
        if net.version == 4 and net.prefixlen < 31:
            return count - 2  # no network or broadcast address
        if net.version == 6 and net.prefixlen < 127:
            return count - 1  # no subnet-router anycast address (all zeros)
        return count

    def addresses(self) -> Iterator[IPAddress]:
        for net in self.nets:
            first = int(net.network_address)
            last = int(net.broadcast_address)
            if net.version == 4 and net.prefixlen < 31:
                first, last = first + 1, last - 1
            elif net.version == 6 and net.prefixlen < 127:
                first += 1
            cls = ipaddress.IPv4Address if net.version == 4 else ipaddress.IPv6Address
            for value in range(first, last + 1):
                yield cls(value)


@dataclass
class Mapping:
    """Clients, the addresses that are not clients, and real-to-dummy pairs."""

    client_nets: list[IPNetwork] = field(
        default_factory=lambda: [parse_net(n) for n in DEFAULT_CLIENT_NETS]
    )
    dummy_nets_v4: list[IPNetwork] = field(
        default_factory=lambda: [parse_net(n) for n in DOC_NETS_V4]
    )
    dummy_nets_v6: list[IPNetwork] = field(
        default_factory=lambda: [parse_net(n) for n in DOC_NETS_V6]
    )
    pairs: dict[IPAddress, IPAddress] = field(default_factory=dict)
    clients: list[IPAddress] = field(default_factory=list)  # first appearance order
    loaded: int = 0  # pairs that came from --map-in
    names: list[bytes] = field(default_factory=list)  # device names, first appearance order
    names_loaded: int = 0
    names_skipped: set[bytes] = field(default_factory=set)  # too short or generic
    _name_keys: dict[bytes, int] = field(default_factory=dict)  # lower-case name -> number
    _client_set: set[IPAddress] = field(default_factory=set)
    _others: set[IPAddress] = field(default_factory=set)

    # Classification ----------------------------------------------------------

    def is_client(self, address: IPAddress) -> bool:
        address = unmap(address)
        if _never_client(address):
            return False
        return any(address in net for net in self.client_nets if net.version == address.version)

    # Scanning ----------------------------------------------------------------

    def observe(self, address: IPAddress) -> None:
        address = unmap(address)
        if address in self._client_set or address in self._others:
            return
        if self.is_client(address):
            self._client_set.add(address)
            self.clients.append(address)
        else:
            self._others.add(address)

    def observe_name(self, name: bytes | None, given: bool = False) -> None:
        if name is None:
            return
        name = name.strip(b"\0 .")
        if not name:
            return
        key = name.lower()
        if key in self._name_keys:
            return
        if len(key) == 15 and any(k[:15] == key for k in self._name_keys if len(k) > 15):
            return  # the 15-character form NetBIOS cuts a known name to
        if not acceptable(name, given):
            self.names_skipped.add(key)
            return
        self.names.append(name)
        self._name_keys[key] = len(self.names)

    def name_masker(self) -> NameMasker:
        return NameMasker((name, number) for number, name in enumerate(self.names, 1))

    # Assigning ---------------------------------------------------------------

    def assign(self) -> None:
        """Give every client seen a dummy address, in order of first appearance."""
        taken = set(self.pairs.values()) | self._others | self._client_set
        for version, nets in ((4, self.dummy_nets_v4), (6, self.dummy_nets_v6)):
            wanted = [c for c in self.clients if c.version == version and c not in self.pairs]
            if not wanted:
                continue
            pool = Pool(nets)
            free = pool.size() - self._overlap(nets)
            free -= sum(
                1
                for a in taken
                if a.version == version and any(a in n for n in nets) and not self.is_client(a)
            )
            if len(wanted) > free:
                ranges = ", ".join(str(n) for n in nets)
                raise MappingError(
                    f"{len(wanted)} IPv{version} clients need dummy addresses, but only "
                    f"{max(free, 0)} are free in {ranges}. Give a larger range with --dummy-net."
                )
            addresses = pool.addresses()
            for client in wanted:
                for candidate in addresses:
                    if candidate not in taken and not self.is_client(candidate):
                        self.pairs[client] = candidate
                        taken.add(candidate)
                        break
                else:  # pragma: no cover - guarded by the count above
                    raise MappingError(f"ran out of IPv{version} dummy addresses")

    def _overlap(self, nets: list[IPNetwork]) -> int:
        """Usable pool addresses that lie in client ranges (and so are never handed out)."""
        total = 0
        for net in nets:
            for client in self.client_nets:
                if client.version != net.version:
                    continue
                if net.subnet_of(client):
                    total += Pool._usable(net)
                elif client.subnet_of(net):
                    total += client.num_addresses
        return total

    # Lookup ------------------------------------------------------------------

    def dummy_for(self, address: IPAddress) -> IPAddress | None:
        """The dummy for a client address, keeping the IPv4-mapped form; else None."""
        inner = unmap(address)
        dummy = self.pairs.get(inner)
        if dummy is None:
            return None
        if inner is not address:  # ::ffff:a.b.c.d stays IPv4-mapped
            return ipaddress.IPv6Address(b"\0" * 10 + b"\xff\xff" + dummy.packed)
        return dummy

    def dummy_bytes(self, packed: bytes) -> bytes | None:
        """Packed address in, packed dummy out (same length), or None."""
        address: IPAddress
        if len(packed) == 4:
            address = ipaddress.IPv4Address(packed)
        elif len(packed) == 16:
            address = ipaddress.IPv6Address(packed)
        else:
            return None
        dummy = self.dummy_for(address)
        return None if dummy is None else dummy.packed

    def label(self, address: IPAddress) -> str:
        """How a client is named in reports: by its dummy, never by its real address."""
        dummy = self.pairs.get(unmap(address))
        return f"the client masked as {dummy}" if dummy else "an unmapped client"

    # Map files ---------------------------------------------------------------

    def load(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except OSError as error:
            raise MappingError(f"cannot read {path}: {error.strerror}") from None
        except ValueError:
            raise MappingError(f"{path} is not a flowmask map file") from None
        if not isinstance(data, dict) or data.get("format") != MAP_FORMAT:
            raise MappingError(f"{path} is not a flowmask map file")
        if data.get("version") not in (1, MAP_VERSION):
            raise MappingError(f"{path} has map version {data.get('version')!r}; expected 2")
        entries = data.get("map")
        if not isinstance(entries, dict):
            raise MappingError(f"{path} has no map")
        used: set[IPAddress] = set()
        for real_text, dummy_text in entries.items():
            try:
                real = unmap(ipaddress.ip_address(real_text))
                dummy = ipaddress.ip_address(dummy_text)
            except ValueError:
                raise MappingError(f"{path}: an entry is not a pair of addresses") from None
            if real.version != dummy.version:
                raise MappingError(f"{path}: an entry maps IPv{real.version} to IPv{dummy.version}")
            if dummy in used or self.is_client(dummy):
                raise MappingError(f"{path}: dummy {dummy} is used twice or is itself a client")
            used.add(dummy)
            self.pairs[real] = dummy
        self.loaded = len(self.pairs)
        names = data.get("names", [])
        if not isinstance(names, list) or not all(
            isinstance(e, dict) and isinstance(e.get("name"), str) for e in names
        ):
            raise MappingError(f"{path}: the names list is not readable")
        for entry in names:  # in order: a name's number decides its dummy
            self.observe_name(entry["name"].encode("utf-8", "surrogateescape"), given=True)
        self.names_loaded = len(self.names)

    def save(self, path: Path) -> None:
        data = {
            "format": MAP_FORMAT,
            "version": MAP_VERSION,
            "warning": MAP_WARNING,
            "map": {str(real): str(dummy) for real, dummy in self.pairs.items()},
            "names": [
                {
                    "name": name.decode("utf-8", "surrogateescape"),
                    "dummy": dummy_name(number, len(name)),
                }
                for number, name in enumerate(self.names, 1)
            ],
        }
        text = json.dumps(data, indent=2) + "\n"
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            raise MappingError(f"{path} already exists; flowmask does not overwrite") from None
        except OSError as error:
            raise MappingError(f"cannot create {path}: {error.strerror}") from None
        with open(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
