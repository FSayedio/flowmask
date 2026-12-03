# Decisions

A short record of design decisions, the reason for each, and a public source for
any fact a decision relies on. Entries are based on public documentation, on
measurements described in the entry, or on general engineering practice.

## 2026-12-03: Name

`flowmask` was free on PyPI (no project page, no simple index entry) and on
GitHub under FSayedio when checked on 2026-12-03. One unrelated repository
with a longer name (`FlowMaskAI`) exists under another account.

## 2026-12-03: What it replaces, and what it keeps

flowmask replaces client IP addresses and nothing else. Hardware addresses,
device and host names, domain names, server addresses and packet contents are
kept as they were. The documentation describes the output in exactly those
terms: what is replaced and what is kept, and makes no wider claim.
(Device names were added later the same day: see "Device names are replaced
too" below.)

- Why: the masked files must still line up with each other and still be
  useful for analysis (which application, which server, how much). Claiming
  more than address replacement would mislead: names, hardware addresses and
  contents can still identify a device or a person.

## 2026-12-03: opticflow's -log writes classic pcap

`opticflow -log NAME` runs `dumpcap -q -i IFACE -f "host ADDRESS" -F pcap -w -`
and copies the stream into `NAME.pcap`, so the capture is classic pcap with
the engine interface's link type (Ethernet on flowspool's `lima0`). `NAME.txt`
holds exactly what was printed, without colour: a start line naming the
device, a line naming the capture filter, and box-drawn tables whose columns
are padded to the widest value.

- Source: `src/opticflow/capture.py` and `app.py` in
  https://github.com/FSayedio/opticflow at commit 9b9434f.
- Consequence: flowmask reads pcapng too, but the main case is classic pcap,
  and text masking has to keep box-drawn tables aligned.

## 2026-12-03: Standard library only; no tcprewrite, no Scapy at run time

flowmask parses and rewrites packets itself with the Python standard library.

- tcprewrite (tcpreplay 4.x) maps CIDR blocks to CIDR blocks (`--pnat`,
  `--srcipmap`), cannot export its mapping for the text log, skips checksum
  recalculation when a packet's captured length differs from its length on the
  wire ("Unable to checksum packet: L4 length exceeds captured data"), offers
  `--fixlen pad|trunc|del` for cut-short packets (which changes lengths or
  drops packets), writes through `pcap_dump_open` (so pcapng comes out as
  classic pcap), and does not rewrite the IP header quoted inside ICMP errors.
  Sources: `src/tcpedit/tcpedit_opts.def`, `src/tcpedit/checksum.c`,
  `src/tcpedit/edit_packet.c` and `src/tcprewrite.c` in
  https://github.com/appneta/tcpreplay (master, read 2026-12-03).
- Scapy rebuilds packets and, in the usual approach, recomputes checksums
  over the captured bytes, which puts new errors into cut-short packets; it is
  also a large dependency for a tool that runs in the flowspool VM.
- Decided with the user on 2026-12-03: the rewriter stays stdlib-only; tests
  build packets with a stdlib generator and check checksums with an
  independent full recomputation, and CI also checks with tshark on Linux.

## 2026-12-03: Client ranges and the dummy pool

Clients are, by default, addresses in the private and local ranges: IPv4
`10/8`, `172.16/12`, `192.168/16`, `100.64/10` (shared address space, RFC
6598), `169.254/16`, `127/8`; IPv6 `fc00::/7`, `fe80::/10`, `::1`. An
IPv4-mapped IPv6 address is judged by its IPv4 part. Multicast, unspecified
and the limited broadcast address are never clients. `--client-net` replaces
the default.

Dummies come from RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, hosts .1 to .254 only, 762 addresses) and RFC 3849
(`2001:db8::/32`, from `::1` up), in order of first appearance across all
inputs in command-line order. A dummy is never an address that appears in the
input, and never one inside the client ranges. Too many clients stops the run
with a message, unless `--dummy-net` names a larger range.

- Why 100.64/10 is in the default: devices behind carrier-grade NAT have such
  addresses. Agreed with the user on 2026-12-03.
- Why .0 and .255 are skipped: tools treat them as network and broadcast
  addresses.

## 2026-12-03: One mapping per run, built before anything is written

Every input is scanned first, then the mapping is built, then every output is
written with it. If writing fails, outputs already created in that run are
removed. Outputs are created with `O_EXCL` and mode 0600, so an existing file
is never overwritten. The mapping is printed only with `--show-map`; map files
(`--map-out`, `--map-in`) are JSON with a `warning` field, mode 0600, and a
warning on stderr whenever one is written or read.

## 2026-12-03: Text alignment

A replacement that changes length takes the difference from the padding beside
the address when the address sits in a column. A column is recognised when
another line of the same block of lines has a word starting (left-aligned) or
ending (right-aligned) at the same place behind the same kind of divider, or
has a rule character there (a separator line). When the padding is too short,
the column is widened at its first padding position in every line that shares
it, with spaces, or with the rule character in separator lines. Free text in a
framed line (`╭─ … ─╮`) takes the difference from the run of rule characters
after it, so the frame keeps its width. Other free text is replaced as it is.

- Why: opticflow's tables pad to the widest value, so a longer dummy would
  otherwise push every later column out of line.

## 2026-12-03: tcpdump's address.port form

`10.42.0.5.443` is read as an address and a port. A version-like string such
as `1.10.42.0.5.2` is not replaced, and verification then reports it, so it is
never silently left.

## 2026-12-03: Checksums by incremental update (RFC 1624)

For each checksum covering a changed address (IPv4 header; TCP, UDP, UDP-Lite
and ICMPv6 through their pseudo-headers; ICMP when a quoted header changed;
the quoted inner IPv4 header and inner transport checksums), flowmask adds
`~m + m'` for every changed 16-bit word to `~HC` (RFC 1624, equation 3).
Inner checksums are fixed first, so the outer ICMP checksum also accounts for
their change.

- Why: it needs only the checksum field and the changed words, so it works on
  packets cut short by the snapshot length and on IP fragments (the first
  fragment carries the checksum of the whole datagram), and a checksum that
  was wrong (for example from checksum offloading on the capturing host)
  stays wrong by the same amount: the masked capture has no checksum error
  the original did not have.
- A UDP checksum of zero over IPv4 means "none" and stays zero; a computed
  zero is written as 0xFFFF (RFC 768).
- With an IPv6 routing header that has segments left, the pseudo-header holds
  the final destination from the routing header, so a change to the
  destination field does not touch the transport checksum.
- An Ethernet frame check sequence, when the file says frames carry one
  (pcapng `if_fcslen`, or the pcap header's FCS bits, draft-ietf-opsawg-pcap
  section 4), is recomputed only when it was correct and the frame complete.
- Source: RFC 1624, https://www.rfc-editor.org/rfc/rfc1624.

## 2026-12-03: What cannot be fixed in a cut-short packet

- An address cut off by the snapshot length: its captured bytes are replaced
  with the matching bytes of the dummy of the first client whose address starts
  with them.
- A checksum whose covered address was not captured at all, or a checksum cut
  between its two bytes, is left as captured: its correct new value depends on
  bytes that were never captured. (Such a checksum is a function of the real
  address; snapshot lengths that small are unusual.)
- An ICMP error cut inside its quoted packet: the outer checksum cannot account
  for a quoted checksum that was not captured. Wireshark cannot verify an ICMP
  checksum of a message that was cut short either, so it reports nothing new.
- Tests check that masking a packet cut at any byte gives exactly the first
  bytes of the whole packet masked, except in these cases.

## 2026-12-03: What is rewritten inside packets, and what is only reported

Rewritten: IPv4 and IPv6 source and destination, ARP sender and target, the
IP header quoted in ICMP and ICMPv6 errors, the ICMP redirect gateway, the
IPv6 neighbour discovery target (and redirect destination), IP-in-IP and
6in4 inner headers, and in pcapng the interface address options and name
resolution records (names kept).

- Why neighbour discovery: it is IPv6's counterpart of ARP. Agreed with the
  user on 2026-12-03.
- Everything else (DHCP, DNS, mDNS, SSDP, SIP, STUN, FTP, HTTP, IPv4 options,
  routing headers, GRE, VXLAN, GTP) is packet contents: left as it was and
  reported by verification. Device names inside those contents are the one
  exception (see "Device names are replaced too").

## 2026-12-03: Verification is always on

After writing, every output is searched for every original client address: as
text (any spelling, reverse lookup names, the comma form), and in captures as
raw bytes (the address, an IPv4 address in little-endian byte order, a
reverse name in DNS wire format, STUN's XOR-mapped IPv4 form), in packets
(link-layer headers included) and in pcapng options and metadata blocks. pcap record
headers (times and lengths) are not searched. Each leftover is reported with
its place, by the client's dummy address, and the exit status is 1 unless
`--allow-leftovers` is given.

- A raw 4-byte match can occur by chance in large binary payloads; the report
  says where each match sits so it can be judged.
- Hardware addresses are kept, but some hold an IPv4 address: Docker's
  `02:42:` followed by the container's address (nDPI's
  `log4j-webapp-exploit.pcap`, Linux cooked header bytes 8 to 11), or
  hand-made test addresses (`dlms.pcap`). The report names the Ethernet or
  Linux cooked address field.

## 2026-12-03: Round-trip check

`scripts/roundtrip_check.py` runs `ndpiReader -q -i FILE -C CSV` on both
captures, matches flows by protocol, the unordered pair of endpoints after
translating the original's addresses through the mapping, and start time when
several flows share a key. It compares application, server name, packets,
bytes, start time and duration, and which side is the client; then
`flowreel summary` and `flowreel list` (direction fix); then, with tshark,
frames with a bad checksum (`*.checksum.status == 0`, with IP, TCP and UDP
checksum checking switched on) or a malformed packet.

- flowreel's direction fix uses Python's `ipaddress.is_private`, which is true
  for the three RFC 5737 ranges and for `2001:db8::/32`. A private client
  therefore stays "private" after masking. It is not true for `100.64.0.0/10`
  or for a public address given with `--client-net`, so such clients can be
  turned round differently when the ports do not decide. The check reports
  any flow where that happens, with the original address's category only.

## 2026-12-03: What nDPI notices about documentation addresses

Measured with `scripts/roundtrip_check.py` on nDPI 6.0's public sample
captures (`tests/cfgs/default/pcap` at tag 6.0) and read in nDPI 6.0's source:

- nDPI's `ndpi_is_public_ipv4` (`src/lib/ndpi_main.c`) counts only `10/8`,
  `172.16/12`, `192.168/16`, `127/8` and `224/4` as non-public, so the RFC 5737
  documentation ranges are "public" to nDPI (while Python's `is_private`, which
  flowreel uses, calls them private). In nDPI 6.0 this matters for:
  - Sonos over UDP (`src/lib/protocols/sonos.c`), detected only towards a
    non-public destination: a private Sonos flow becomes Unknown after
    masking, and ndpiReader leaves it out of its flow CSV (`sonos.pcapng`).
  - the "Unusual TCP fingerprint" risk, which nDPI skips for private sources
    but not for documentation ones (risks are not in the compared columns).
  - IP-list matching, done only for public addresses; documentation addresses
    are on no list, so this changes nothing.
- NetBIOS datagrams to UDP port 138 (`src/lib/protocols/netbios.c`): nDPI
  labels the flow NetBIOS, and SMBv1 with the host name, only when the source
  address inside the NetBIOS datagram header (payload bytes 4 to 7) equals the
  IP source address. flowmask rewrites the IP header and leaves that payload
  field, so such flows lose the `SMBv1` label and host name, and verification
  reports the field as a leftover.
- EGD (`src/lib/protocols/egd.c`, line 42): nDPI recognises EGD only when
  the ProducerID at payload bytes 4 to 7 equals the IP source address. The
  EGD flow in `egd.pcapng` is no longer recognised after masking.
- Lustre (`src/lib/protocols/lustre.c`, lines 51 to 69): nDPI recognises
  LNet only when the destination address in the LNet header (payload bytes 8
  or 24, little-endian) equals the IP destination. Both Lustre flows in
  `lustre.pcapng` are no longer recognised; verification finds the copies as
  little-endian IPv4 bytes.
- Rewriting these payload copies would keep the labels, but would change
  packet contents, which flowmask keeps as they were. Not done; decided with
  the user on 2026-12-03.

## 2026-12-03: Device names are replaced too

The names client devices give themselves are replaced with dummy names, by
default; `--keep-names` turns this off and `--device-name` adds names.
Decided with the user on 2026-12-03, after measuring that three of four of
their test captures carry the device's own name in mDNS announcements, and
one in DHCP host name options, while opticflow's log names the device only by
its address (`device {self.device}`, `src/opticflow/app.py`).

- Where names are learned: mDNS and LLMNR records that give a client's
  address (the host label of `NAME.local`, or a single-label LLMNR name), PTR
  records for a client's reverse name, and in messages a client sends, service
  instance names and SRV targets (RFC 6763 section 4.1); DHCP options 12 and
  81 in client requests (RFC 2132, RFC 4702); DHCPv6 option 39 (RFC 4704);
  NetBIOS name registrations and positive responses from a client, and the
  source name of NetBIOS datagrams a client sends, unique names with suffix
  0x00 or 0x20 only (RFC 1002 sections 4.2.2 and 4.4). Domain names
  and server names are not device names and stay.
- Learned names shorter than 4 bytes, all digits, or factory defaults that
  identify no one (`localhost`, `iphone`, `ipad`, `android`, `raspberrypi`,
  `workgroup`, `unknown`) are left. Why 4: a short name would match by chance
  in binary payloads; a 4-letter name, matched in any case, is expected
  about once in 270 MB of random bytes. Given names need 2 characters.
- Same length: a name's dummy is `device<N>` padded with `x` (shorter forms
  `dev<N>`, `d<N>` for short names), N in order of first appearance, upper
  case where the original was. Lengths, DNS compression offsets, pcapng
  block sizes and text columns stay as they were, and checksums are adjusted
  with the same incremental method as for addresses.
- Forms: plain bytes or text in any letter case, UTF-16LE (Windows, SMB),
  NetBIOS first-level encoding (RFC 1001 section 14.1) of the first 15
  characters, and for a name longer than 15 characters its first 15 as plain
  text (NetBIOS cuts names there, and SMB browser announcements and nDPI's
  output show that form). A 15-character name learned that is the start of a
  known longer name is the same device. Where two names share a form, the
  earlier-numbered one keeps it in every form. Verification searches for
  exactly these forms.
- Text logs get a dummy of the same length in characters (so columns stay
  straight); packets get one of the same length in bytes. They differ only
  for names with characters outside ASCII. The round-trip check translates
  nDPI's server-name field by bytes, as in the capture.
- No word-boundary rule. A first version replaced a name only between
  characters that are not letters or digits. In a DHCP request the host name
  (option 12) was followed by option 81, whose code byte 0x51 is the letter
  `Q`, so the name was left, and verification, using the same rule, missed it.
  Names are therefore replaced and searched for wherever their bytes appear,
  even inside a longer word.
- A name in a later IP fragment is left: the transport checksum that covers
  it is in the first fragment, another packet. Verification reports it. A
  name is never written over an address or checksum field.
- Map files are version 2, with a `names` list (version 1 files are still
  read). A name's number, and so its dummy, comes from its place in the list.
- Measured on the user's four captures: 2 names learned in each of three,
  13 to 18 replacements per capture, and the round-trip check unchanged
  (all flows matched, no differences). Learning names again from the masked
  outputs finds no name that is not a dummy.
- Measured on nDPI 6.0's 629 sample captures: 55 names in 23 files, no
  device name left in any output, and the same 11 files as before failing
  the round-trip check, for the reasons in "What nDPI notices about
  documentation addresses". The first run found two faults, fixed since:
  names with characters outside ASCII were translated by characters in the
  round-trip check (`iphone.pcap`), and the 15-character NetBIOS form of a
  longer name was not replaced as plain text (`1kxun.pcap`).
