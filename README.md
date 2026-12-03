# flowmask

[![CI](https://github.com/FSayedio/flowmask/actions/workflows/ci.yml/badge.svg)](https://github.com/FSayedio/flowmask/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/FSayedio/flowmask/blob/main/LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)

**Replace client IP addresses with dummy addresses, and the names client
devices give themselves with dummy names, in a text log and in the matching
capture file, using the same mapping in both, so a flow in the log still lines
up with its packets in the capture.**

```bash
flowmask phone.txt phone.pcap      # writes phone.masked.txt and phone.masked.pcap
```

It is made for the pair that [opticflow](https://github.com/FSayedio/opticflow)'s
`-log NAME` writes, and works just as well on a log alone, a capture alone, or
any other plain-text log or table, such as `flowreel list` output from
[flowreel](https://github.com/FSayedio/flowreel).

## What it replaces, and what it keeps

| Replaced | Kept as it was |
| --- | --- |
| client IP addresses, IPv4 and IPv6 | hardware (MAC) addresses |
| device names: the names client devices announce for themselves (see [Device names](#device-names)), and any you add | domain names |
| | server addresses (anything not in the client ranges) |
| | the rest of the packet contents: payloads, DNS and DHCP messages, HTTP headers |
| | timestamps, lengths, ports and every other field |

A client address is one in the private and local ranges, unless you name the
ranges yourself with `--client-net`:

| Default client ranges | |
| --- | --- |
| IPv4 | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `169.254.0.0/16`, `127.0.0.0/8` |
| IPv6 | `fc00::/7`, `fe80::/10`, `::1` |

A device with a public address (for example a phone with a global IPv6
address from its provider) is not a client by default: add its range with
`--client-net`.

Because packet contents are otherwise kept, a capture can still hold a client
address inside a DHCP message, a DNS answer, an mDNS announcement or a URL,
and a device name flowmask never learned. A kept hardware address can hold an
address too: Docker's `02:42:…` addresses end in the container's IPv4
address. flowmask does not rewrite those; it **finds and reports them** (see
Verification below), so you know exactly what is left.

## Before and after

Each picture is drawn from flowmask's own output on a packet or log written
for the purpose (private client addresses, documentation addresses for
servers, a made-up device name). The original is on top and the masked copy
below. Changed bytes are highlighted, and fields that were kept are marked
`kept`.

**Text log**: the same mapping as the capture, and the table stays straight.

![A text log before and after flowmask](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/text-log.svg)

**IPv4 and TCP**: the client address is replaced, and the IPv4 header and TCP
checksums are adjusted. Hardware addresses, the server address and ports are kept.

![An IPv4 TCP packet before and after flowmask](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/ipv4-tcp.svg)

**IPv6 and UDP**

![An IPv6 UDP packet before and after flowmask](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/ipv6-udp.svg)

**ARP**: sender and target addresses.

![An ARP request before and after flowmask](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/arp.svg)

**ICMP errors**: the packet an ICMP error quotes is masked too, with its own
checksums.

![An ICMP error before and after flowmask](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/icmp-error.svg)

**IPv6 neighbour discovery**: the address asked about.

![A neighbour solicitation before and after flowmask](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/neighbour-discovery.svg)

**DHCP**: the host name and FQDN a device sends.

![A DHCP request before and after flowmask](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/dhcp.svg)

**mDNS**: the device's names are replaced. The address inside the answer is
packet contents: it is left, and reported.

![An mDNS announcement before and after flowmask](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/mdns.svg)

**NetBIOS**: the name a device registers, in NetBIOS's encoded form.

![A NetBIOS name registration before and after flowmask](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/netbios.svg)

**The report** for a capture with one leftover, and the exit status.

![flowmask's report for a capture with one leftover](https://raw.githubusercontent.com/FSayedio/flowmask/main/docs/screenshots/report.svg)

To draw them again: `python scripts/make_examples.py docs/screenshots`.

## Install

You need Python 3.10 or newer. Nothing else.

```bash
pipx install git+https://github.com/FSayedio/flowmask.git
```

Without pipx, `python3 -m pip install git+https://github.com/FSayedio/flowmask.git`
works too (in a virtual environment on Debian, whose Python is externally
managed).

## Usage

```text
flowmask [options] FILE [FILE ...]
```

| Option | Effect |
| --- | --- |
| `--client-net CIDR` | a range of client addresses; repeat for more. Replaces the default ranges |
| `--dummy-net CIDR` | take dummy addresses from this range instead; repeat for more |
| `--device-name NAME` | also replace this device name; repeat for more |
| `--keep-names` | leave device names as they are; only addresses are replaced |
| `-o DIR`, `--out-dir DIR` | write the masked files to DIR instead of beside each input |
| `--map-out FILE` | save the mapping (it holds real addresses and names: flowmask warns) |
| `--map-in FILE` | reuse a saved mapping, so later runs give the same dummies |
| `--show-map` | print the real-to-dummy mapping; it is never printed otherwise |
| `--allow-leftovers` | exit with 0 even when verification finds client addresses or names |

Each `NAME.EXT` becomes `NAME.masked.EXT`. flowmask never overwrites a file:
it stops before writing anything if an output already exists. The files it
writes are readable only by you.

Exit status: 0 done and nothing left, 1 client addresses or names remain in the output
(unless `--allow-leftovers`), 2 nothing done (bad arguments, an output exists,
too many clients for the dummy range).

## One mapping for all files

flowmask first reads every file given, collecting the client addresses in
order of first appearance, then hands out dummies in that order, then writes
every output with that one mapping. The same real address always becomes the
same dummy, in the log and in the capture.

Dummy addresses come from the ranges reserved for documentation:
`192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24` (RFC 5737; 762
addresses) and `2001:db8::/32` (RFC 3849). A dummy is never an address that
already appears in the input. With more IPv4 clients than that, flowmask stops
and says so; give a larger range with `--dummy-net`, such as
`--dummy-net 198.18.0.0/15`.

## Device names

flowmask learns the names client devices give themselves from the capture:

| Where | What |
| --- | --- |
| mDNS and LLMNR | the host name in a record that gives a client's address (`lab-laptop` of `lab-laptop.local`); in messages a client sends, its service instance names (`Lab Laptop` of `Lab Laptop._smb._tcp.local`) and SRV targets |
| DHCP | host name (option 12) and client FQDN (option 81) in a client's requests; DHCPv6 client FQDN |
| NetBIOS name service | names a client registers (not workgroup or domain names) |

Add any other name with `--device-name`. Learned names shorter than 4
characters, all digits, or factory defaults that name no one (`iPhone`,
`android`, `localhost` and a few more) are left, and the report says how many.

Each name gets a dummy of exactly the same length (`device1xxx` for
`lab-laptop`, `DEVICE1XXX` for `LAB-LAPTOP`), written wherever the name
appears, in any letter case, in every file given: as text, as UTF-16 (as
Windows writes names) and in NetBIOS's encoded form. A name is replaced even
inside a longer word, so a device named like a common word (`kitchen`) also
changes that word elsewhere, domain names included.

The same length keeps packet and block lengths, DNS name offsets and text
columns unchanged, and checksums are adjusted as for addresses. A name in a
later IP fragment is left (the checksum that covers it is in another packet)
and reported.

## Text logs

Addresses are found as text wherever they appear: `10.42.0.5`,
`10.42.0.5:443`, tcpdump's `10.42.0.5.443`, IPv6 in any spelling
(`fe80::1%en0`, `[fd00::5]:443`, `::ffff:10.42.0.5`) and reverse lookup names
(`5.0.42.10.in-addr.arpa`, `….ip6.arpa`).

A dummy can be longer or shorter than the address it replaces. In a table,
flowmask takes the difference from the padding beside the address, and widens
the whole column when the padding is too short, so the columns stay straight.
opticflow's framed title lines keep their width. Free text is replaced as it
is. Line endings, the encoding and any bytes that are not UTF-8 are kept.

## Captures

Classic pcap (both byte orders, microsecond and nanosecond) and pcapng, with
Ethernet (including VLAN and QinQ tags, PPPoE and MPLS), raw IP, Linux cooked
(v1 and v2) and BSD loopback link layers.

| Rewritten in a packet | |
| --- | --- |
| IPv4 and IPv6 headers | source and destination |
| ARP | sender and target protocol addresses |
| ICMP and ICMPv6 errors | the IP header quoted inside them |
| ICMP redirect | the gateway address |
| IPv6 neighbour discovery | the target address (and a redirect's destination) |
| IP in IP, IPv6 in IPv4 | the inner header too |
| pcapng metadata | interface address options, name resolution records, and device names in options and records |

**Checksums.** The IPv4 header, TCP, UDP, ICMP and ICMPv6 checksums that
cover a changed address or name are adjusted with the incremental method of RFC 1624,
which needs only the old checksum and the changed words. That works on
packets cut short by the capture's snapshot length and on IP fragments, and a
packet that had a wrong checksum before (as with checksum offloading) is
exactly as wrong afterwards, so Wireshark reports nothing new. A frame check
sequence at the end of Ethernet frames is recomputed when it was correct.

Every address and name has the same size before and after, so no length,
block size, timestamp or other field changes: only address, name and checksum
bytes differ.

## Verification

After writing, flowmask searches every output for every original client
address and device name:

- as text, in any spelling, including reverse lookup names and the
  comma-separated form FTP uses (`10,42,0,5`);
- in captures, also as raw bytes: the 4 or 16 address bytes anywhere in a
  packet or link-layer header, an IPv4 address in reverse (little-endian)
  byte order, a reverse lookup name in DNS wire format, and the XOR-mapped
  form STUN uses for IPv4;
- each device name in any letter case, as text, as UTF-16 and NetBIOS-encoded.

Anything found is listed with its line and column, or its packet number, byte
offset and where in the packet it sits, and flowmask exits with 1:

```text
leftovers: 2 places still hold a client address
  phone.masked.pcap packet 41, byte 58: the client masked as 192.0.2.1, IPv4 address bytes, in UDP 67→68 payload (DHCP), DHCP field yiaddr (address offered)
  phone.masked.pcap packet 97, byte 85: the client masked as 192.0.2.1, IPv4 address bytes, in UDP 5353→5353 payload (mDNS), DNS answer A record data
```

Clients and names are shown by their dummies, never their real values. Places a
client's address commonly sits inside packet contents: DHCP (`ciaddr`,
`yiaddr`, requested address), DNS reverse lookups, mDNS, LLMNR and NetBIOS name
announcements, SSDP and UPnP URLs, SIP and SDP, STUN, FTP `PORT`, NAT-PMP and
PCP, and HTTP headers sent to local devices.

## The report

```text
flowmask 0.1.0: 2 files, one mapping
clients found: 3 (2 IPv4, 1 IPv6)
device names found: 2; 1 more left as they are (shorter than 4 characters, all digits, or a factory default)
  phone.txt  -> phone.masked.txt: 412 addresses replaced on 120 lines, 0 device names replaced
  phone.pcap -> phone.masked.pcap: 5120 of 5200 packets changed, 10240 addresses replaced, 18 device names replaced, 15301 checksums adjusted
leftovers: none
```

## Checking that nothing that matters was lost

`scripts/roundtrip_check.py` runs nDPI's `ndpiReader` on the original capture
and on the masked one, matches the flows across the mapping (by protocol,
ports, server address and translated client address, not by order; device
names in the server-name field are translated too), and
reports any flow missing on either side and any difference in application,
server name, packets, bytes, start time, duration or direction. It also
compares `flowreel summary` and `flowreel list` on both, and counts checksum
errors with tshark when it is installed. Its report shows clients and device
names only by their dummies.

```bash
python scripts/roundtrip_check.py phone.pcap
```

## Status and limitations

- Early, but tested: every packet kind above, both file formats, cut-short
  and malformed packets, and text alignment are covered by automated tests on
  macOS and Linux with Python 3.10 and 3.13; on Linux, CI also checks the
  masked test captures with tshark.
- Tunnels other than IP in IP (GRE, VXLAN, GTP) are not followed: their inner
  addresses are left as they are and reported.
- Addresses inside IPv4 options and IPv6 routing headers are left and reported.
- Device names are found only as whole runs of bytes in one packet: a name
  split across two TCP segments, or inside encrypted or compressed data, is
  not replaced (and not found by verification). Names flowmask did not learn
  need `--device-name`.
- A packet cut short in the middle of an address gets the matching bytes of
  the dummy. A checksum whose covered address was not captured at all is left
  as captured, since flowmask cannot know what that address was.
- What an analysis notices: nDPI treats documentation addresses as public
  addresses, so its Sonos-over-UDP detection, which needs a private
  destination, no longer fires. A few nDPI checks compare an address copied
  inside the payload with the IP header, which flowmask leaves as it was:
  NetBIOS datagrams to port 138 lose their `SMBv1` label, and EGD and Lustre
  flows are no longer recognised. Verification reports each of those payload
  copies. Details in DECISIONS.md.
- No Windows testing; use WSL.

## Traffic and privacy

- Logs and captures hold personal data even after masking: domain names,
  hardware addresses, contents and any device name flowmask did not learn
  stay. Share them only as you would share that.
- Map files hold real addresses and names. Keep them private.
- No real traffic here: the test captures are written packet by packet by
  `tests/pcapgen.py`, with documentation addresses and `.example` names only.
- Don't attach captures or logs to issues.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/pytest
```

Design decisions and their reasons are recorded in
[DECISIONS.md](https://github.com/FSayedio/flowmask/blob/main/DECISIONS.md).

## License

[MIT](https://github.com/FSayedio/flowmask/blob/main/LICENSE), copyright 2026 Farhan Sayed.
