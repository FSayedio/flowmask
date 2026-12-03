"""Addresses in plain text: finding them, replacing them, and keeping tables aligned.

Forms found: IPv4 (``10.0.0.5``, ``10.0.0.5:443``, tcpdump's ``10.0.0.5.443``),
IPv6 in any spelling (``fe80::1``, ``[2001:db8::1]:443``, ``fe80::1%en0``,
``::ffff:10.0.0.5``), and reverse lookup names (``5.0.0.10.in-addr.arpa`` and
the ``ip6.arpa`` nibble form).

Alignment: a dummy can be longer or shorter than the address it replaces. When
the address sits in a column (another line of the same block has something
starting, or ending, at the same position), the difference is taken from the
spaces beside it. When those spaces are too few, the whole block is widened at
that column so it stays straight. When the address is free text inside a frame
line (``╭─ … ──╮``), the difference is taken from the run of rule characters
after it, so the frame keeps its width. Anything else is replaced as it is.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from dataclasses import dataclass

from flowmask.addresses import IPAddress, Mapping

_V4 = r"(?:\d{1,3}\.){3}\d{1,3}"
# IPv6 candidates: hex groups and colons (at least two colons), optionally an
# embedded IPv4 tail and a zone. ipaddress decides whether one is valid.
_V6 = r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:\.\d{1,3}){0,3}"
_ZONE = r"(?:%[0-9A-Za-z_.\-]+)?"

TOKEN = re.compile(
    r"(?P<rev4>(?<![\w.])(?:\d{1,3}\.){4}in-addr\.arpa(?![\w-]))"
    r"|(?P<rev6>(?<![\w.])(?:[0-9A-Fa-f]\.){32}ip6\.arpa(?![\w-]))"
    rf"|(?P<v6>(?<![\w.:])(?:{_V6}){_ZONE}(?![\w:]))"
    rf"|(?P<v4>(?<![\w.])(?:{_V4})(?![\w]|\.\d+[^\d.]|\.\d+$|\.[A-Za-z_]))",
    re.IGNORECASE,
)
# tcpdump writes "10.0.0.5.443": an address followed by .PORT. That form is
# accepted only when the rest of the line goes on (": ", " >", ...), so that
# version strings such as 1.2.3.4.5 at a word end stay rare false matches.
_V4_PORT = re.compile(rf"(?<![\w.])(?P<v4>{_V4})(?=\.\d{{1,5}}(?![\w.]))")

RULES = frozenset("─━═-=")


@dataclass(frozen=True)
class Token:
    start: int
    end: int
    address: IPAddress
    kind: str  # "v4", "v6", "rev4", "rev6"
    zone: str = ""


def _reverse4(text: str) -> IPAddress | None:
    parts = text.split(".")[:4]
    try:
        return ipaddress.IPv4Address(".".join(reversed(parts)))
    except ValueError:
        return None


def _reverse6(text: str) -> IPAddress | None:
    nibbles = text.split(".")[:32]
    try:
        return ipaddress.IPv6Address(int("".join(reversed(nibbles)), 16))
    except ValueError:
        return None


def tokens(line: str) -> Iterator[Token]:
    """Every address in a line, left to right, without overlaps."""
    found: list[Token] = []
    for match in TOKEN.finditer(line):
        kind = match.lastgroup or ""
        text = match.group(kind)
        start, end = match.span(kind)
        address: IPAddress | None = None
        zone = ""
        if kind == "rev4":
            address = _reverse4(text)
        elif kind == "rev6":
            address = _reverse6(text)
        elif kind == "v6":
            core, _, zone = text.partition("%")
            core_end = start + len(core)
            # A trailing colon belongs to the sentence ("at fe80::1: done").
            while core.endswith(":") and not core.endswith("::"):
                core = core[:-1]
                core_end -= 1
                zone = ""
            try:
                address = ipaddress.IPv6Address(core)
            except ValueError:
                continue
            end = core_end + (len(zone) + 1 if zone else 0)
            zone = f"%{zone}" if zone else ""
        else:
            try:
                address = ipaddress.IPv4Address(text)
            except ValueError:
                continue
        if address is not None:
            found.append(Token(start, end, address, kind, zone))
    for match in _V4_PORT.finditer(line):
        start, end = match.span("v4")
        if any(t.start <= start < t.end for t in found):
            continue
        try:
            found.append(Token(start, end, ipaddress.IPv4Address(match.group("v4")), "v4"))
        except ValueError:
            continue
    found.sort(key=lambda t: t.start)
    return iter(found)


def replacement(token: Token, mapping: Mapping) -> str | None:
    """The text that replaces a token, or None when it is not a client."""
    dummy = mapping.dummy_for(token.address)
    if dummy is None:
        return None
    if token.kind == "rev4":
        return ".".join(reversed(str(dummy).split("."))) + ".in-addr.arpa"
    if token.kind == "rev6":
        return ".".join(reversed(f"{int(dummy):032x}")) + ".ip6.arpa"
    if token.kind == "v6":
        return _ipv6_text(dummy) + token.zone
    return str(dummy)


def _ipv6_text(address: IPAddress) -> str:
    if address.version == 6 and address.ipv4_mapped is not None:
        return f"::ffff:{address.ipv4_mapped}"
    return str(address)


# Scanning ---------------------------------------------------------------------


def observe_text(text: str, mapping: Mapping) -> None:
    for line in text.splitlines():
        for token in tokens(line):
            mapping.observe(token.address)


# Replacing with alignment -----------------------------------------------------


@dataclass
class _Edit:
    line: int
    token: Token
    new: str
    cell_start: int = 0  # the address plus any text attached to it, such as ":443"
    cell_end: int = 0
    align: str = "free"  # "left", "right", "free"
    edge: int | None = None  # padding column the difference is taken from

    @property
    def delta(self) -> int:
        return len(self.new) - (self.token.end - self.token.start)


def _word_starts(line: str) -> set[int]:
    return {i for i, ch in enumerate(line) if ch != " " and (i == 0 or line[i - 1] == " ")}


def _word_ends(line: str) -> set[int]:
    n = len(line)
    return {i + 1 for i, ch in enumerate(line) if ch != " " and (i + 1 == n or line[i + 1] == " ")}


def _padding(line: str, position: int) -> bool:
    return position >= len(line.rstrip(" ")) or line[position] == " " or line[position] in RULES


def _blocks(lines: list[str]) -> Iterator[range]:
    """Runs of consecutive non-blank lines."""
    start = None
    for index, line in enumerate(lines):
        if line.strip():
            if start is None:
                start = index
        elif start is not None:
            yield range(start, index)
            start = None
    if start is not None:
        yield range(start, len(lines))


def _members(lines: list[str], block: range, at: int, line: int, words: dict) -> list[int]:
    """Lines around ``line`` that share a column at ``at``.

    A line shares it when a word starts (or ends) there behind the same kind of
    divider (a box line such as ``│``, or not), or when it is a separator line
    with a rule character there. The run stops at the first line that does not.
    """
    own = _bar_before(lines[line], at)

    def shares(index: int) -> bool:
        text = lines[index]
        if at < len(text) and text[at] in RULES:
            return True  # a separator line
        return at in words[index] and _bar_before(text, at) == own

    members = [line]
    index = line - 1
    while index >= block.start and shares(index):
        members.insert(0, index)
        index -= 1
    index = line + 1
    while index < block.stop and shares(index):
        members.append(index)
        index += 1
    return members


def _bar_before(line: str, at: int) -> bool:
    """Is the character two places before ``at`` a table divider such as │ or |?"""
    if at < 2:
        return False
    char = line[at - 2]
    return char == "|" or 0x2500 <= ord(char) <= 0x257F


def _edge(lines: list[str], members: list[int], origin: int, step: int) -> int | None:
    """The nearest column from ``origin`` that is padding on every member line."""
    position = origin
    for _ in range(64):
        if position < 0:
            return None
        if all(_padding(lines[i], position) for i in members):
            return position
        position += step
    return None


def _mask_block(lines: list[str], block: range, mapping: Mapping, counts: list[int]) -> None:
    edits: list[_Edit] = []
    for index in block:
        line = lines[index]
        for token in tokens(line):
            new = replacement(token, mapping)
            if new is None:
                continue
            cell_start, cell_end = token.start, token.end
            while cell_start > 0 and line[cell_start - 1] != " ":
                cell_start -= 1
            while cell_end < len(line) and line[cell_end] != " ":
                cell_end += 1
            edits.append(_Edit(index, token, new, cell_start, cell_end))
    if not edits:
        return
    counts[0] += len(edits)
    counts[1] += len({e.line for e in edits})

    starts = {i: _word_starts(lines[i]) for i in block}
    ends = {i: _word_ends(lines[i]) for i in block}
    widen: dict[int, int] = {}  # column (original coordinates) -> extra width
    widen_lines: dict[int, set[int]] = {}
    for edit in edits:
        line = lines[edit.line]
        if edit.delta == 0:
            continue
        left = _members(lines, block, edit.cell_start, edit.line, starts)
        right = _members(lines, block, edit.cell_end, edit.line, ends)
        if any(edit.cell_start in starts[i] for i in left if i != edit.line):
            members = left
            gap = len(line) - edit.cell_end - len(line[edit.cell_end :].lstrip(" "))
            if edit.cell_end + gap >= len(line):
                continue  # last cell on the line: nothing to its right
            edge = _edge(lines, members, edit.cell_end, +1)
            if edge is None or not edit.cell_end <= edge <= edit.cell_end + gap:
                continue
            edit.align = "left"
        elif any(edit.cell_end in ends[i] for i in right if i != edit.line):
            members = right
            gap = edit.cell_start - len(line[: edit.cell_start].rstrip(" "))
            if edit.cell_start == 0:
                continue  # nothing to its left to take room from
            edge = _edge(lines, members, edit.cell_start - 1, -1)
            if edge is None or not edit.cell_start - gap <= edge < edit.cell_start:
                continue
            edit.align = "right"
        else:
            continue
        edit.edge = edge
        widen_lines.setdefault(edge, set()).update(members)
        # Keep one space between cells; a cell at the start of the line needs none.
        keep = 0 if edit.align == "right" and edit.cell_start == gap else 1
        need = edit.delta - (gap - keep)
        if need > 0:
            widen[edge] = max(widen.get(edge, 0), need)

    per_line: dict[int, list[tuple[int, int, str]]] = {i: [] for i in block}
    consumed: set[tuple[int, int]] = set()
    for edit in edits:
        line = lines[edit.line]
        changes = per_line[edit.line]
        changes.append((edit.token.start, edit.token.end, edit.new))
        if edit.align == "left" and edit.edge is not None:
            gap = len(line) - edit.cell_end - len(line[edit.cell_end :].lstrip(" "))
            spaces = gap + widen.get(edit.edge, 0) - edit.delta
            changes.append((edit.cell_end, edit.cell_end + gap, " " * spaces))
            consumed.add((edit.line, edit.edge))
        elif edit.align == "right" and edit.edge is not None:
            gap = edit.cell_start - len(line[: edit.cell_start].rstrip(" "))
            spaces = gap + widen.get(edit.edge, 0) - edit.delta
            changes.append((edit.cell_start - gap, edit.cell_start, " " * spaces))
            consumed.add((edit.line, edit.edge))
        elif edit.delta and not any(
            e.align != "free" for e in edits if e.line == edit.line and e is not edit
        ):
            _absorb_in_rule(line, edit.token.end, edit.delta, changes)
    for edge, extra in widen.items():
        for index in sorted(widen_lines[edge]):
            line = lines[index]
            if (index, edge) in consumed or edge >= len(line.rstrip(" ")):
                continue
            char = line[edge] if line[edge] in RULES else " "
            per_line[index].append((edge, edge, char * extra))
    for index, changes in per_line.items():
        if changes:
            lines[index] = _apply(lines[index], changes)


def _absorb_in_rule(line: str, after: int, delta: int, changes: list) -> None:
    """Keep a frame line's width by growing or shrinking its run of rule characters."""
    match = re.compile(r"([─━═=\-])\1{2,}").search(line, after)
    if not match:
        return
    char = match.group(1)
    run_start, run_end = match.span()
    if delta < 0:
        changes.append((run_end, run_end, char * -delta))
    else:
        take = min(delta, run_end - run_start - 1)
        if take > 0:
            changes.append((run_end - take, run_end, ""))


def _apply(line: str, changes: list[tuple[int, int, str]]) -> str:
    out = []
    cursor = 0
    for start, end, text in sorted(changes, key=lambda c: (c[0], c[1])):
        if start < cursor:
            continue  # overlapping edit: the first one wins
        out.append(line[cursor:start])
        out.append(text)
        cursor = end
    out.append(line[cursor:])
    return "".join(out)


def mask_text(text: str, mapping: Mapping) -> tuple[str, int, int]:
    """Replace every client address. Returns the text, addresses replaced, lines changed."""
    pieces = text.splitlines(keepends=True)
    lines = [p.rstrip("\r\n") for p in pieces]
    endings = [p[len(line) :] for p, line in zip(pieces, lines, strict=True)]
    counts = [0, 0]
    for block in _blocks(lines):
        _mask_block(lines, block, mapping, counts)
    masked = "".join(line + ending for line, ending in zip(lines, endings, strict=True))
    return masked, counts[0], counts[1]
