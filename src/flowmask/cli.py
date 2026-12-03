"""Command line: flowmask [options] FILE [FILE ...]."""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

from flowmask import __version__, captures, names, text, verify
from flowmask.addresses import (
    DEFAULT_CLIENT_NETS,
    MAP_WARNING,
    Mapping,
    MappingError,
    parse_net,
)

EXIT_OK, EXIT_LEFTOVERS, EXIT_ERROR = 0, 1, 2
SHOWN_LEFTOVERS = 40

DESCRIPTION = """\
Replace client IP addresses with addresses reserved for documentation, and the
names client devices give themselves with dummy names of the same length, in
text logs and capture files (pcap, pcapng), using one mapping for every file.
"""

EPILOG = f"""\
Clients are, by default, addresses in {", ".join(DEFAULT_CLIENT_NETS)}.
Every other address is left as it was. Each FILE gets a new file beside it,
NAME.masked.EXT; flowmask never overwrites a file.

Device names are learned from mDNS, LLMNR, DHCP and NetBIOS name messages
(add others with --device-name) and replaced wherever they appear.

Kept as they were: hardware (MAC) addresses, domain names, server addresses
and the rest of the packet contents. After writing, every output is searched
for every original client address and device name; anything found is
reported, and the exit status is 1 unless --allow-leftovers is given.

example:
  flowmask phone.txt phone.pcap      writes phone.masked.txt and phone.masked.pcap
"""


class Fatal(Exception):
    pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flowmask",
        description=DESCRIPTION,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("files", nargs="+", metavar="FILE", help="text logs and captures")
    parser.add_argument(
        "--client-net",
        action="append",
        metavar="CIDR",
        default=[],
        help="a range of client addresses (repeatable); replaces the default",
    )
    parser.add_argument(
        "--dummy-net",
        action="append",
        metavar="CIDR",
        default=[],
        help="take dummy addresses from this range instead (repeatable)",
    )
    parser.add_argument(
        "--device-name",
        action="append",
        metavar="NAME",
        default=[],
        help="also replace this device name (repeatable)",
    )
    parser.add_argument(
        "--keep-names",
        action="store_true",
        help="leave device names as they are (only addresses are replaced)",
    )
    parser.add_argument(
        "-o",
        "--out-dir",
        metavar="DIR",
        type=Path,
        help="write the masked files here instead of beside each input",
    )
    parser.add_argument(
        "--map-in",
        metavar="FILE",
        type=Path,
        help="reuse the mapping saved in FILE (it holds real addresses)",
    )
    parser.add_argument(
        "--map-out",
        metavar="FILE",
        type=Path,
        help="save the mapping to FILE (it holds real addresses)",
    )
    parser.add_argument(
        "--show-map",
        action="store_true",
        help="print the real-to-dummy mapping (real addresses and names on screen)",
    )
    parser.add_argument(
        "--allow-leftovers",
        action="store_true",
        help="exit with 0 even if client addresses or names remain in the output",
    )
    parser.add_argument("--version", action="version", version=f"flowmask {__version__}")
    return parser


def output_path(source: Path, out_dir: Path | None) -> Path:
    name = source.name
    stem, dot, suffix = name.rpartition(".")
    masked = f"{stem}.masked.{suffix}" if dot and stem else f"{name}.masked"
    return (out_dir or source.parent) / masked


@dataclass
class Job:
    source: Path
    target: Path
    kind: str
    summary: str = ""
    notes: list[str] = field(default_factory=list)


def _same(a: Path, b: Path) -> bool:
    try:
        return a.resolve() == b.resolve() or (b.exists() and os.path.samefile(a, b))
    except OSError:
        return False


def plan(arguments: argparse.Namespace) -> list[Job]:
    jobs = []
    if arguments.out_dir is not None and not arguments.out_dir.is_dir():
        raise Fatal(f"{arguments.out_dir} is not a folder")
    sources = [Path(f) for f in arguments.files]
    for source in sources:
        if not source.is_file():
            raise Fatal(f"{source} is not a file")
        target = output_path(source, arguments.out_dir)
        if target.exists() or target.is_symlink():
            raise Fatal(f"{target} already exists; flowmask does not overwrite files")
        if any(_same(target, s) for s in sources):
            raise Fatal(f"{target} is also an input")
        if any(_same(target, j.target) for j in jobs):
            raise Fatal(f"two inputs would both be written to {target}")
        try:
            kind = captures.detect(source)
        except OSError as error:
            raise Fatal(f"cannot read {source}: {error.strerror}") from None
        jobs.append(Job(source, target, kind))
    if arguments.map_out is not None:
        if arguments.map_out.exists() or arguments.map_out.is_symlink():
            raise Fatal(f"{arguments.map_out} already exists; flowmask does not overwrite files")
        if any(_same(arguments.map_out, p) for p in [*sources, *(j.target for j in jobs)]):
            raise Fatal("--map-out must name a file of its own")
    return jobs


def build_mapping(arguments: argparse.Namespace) -> Mapping:
    kwargs = {}
    if arguments.client_net:
        kwargs["client_nets"] = [parse_net(n) for n in arguments.client_net]
    v4 = [parse_net(n) for n in arguments.dummy_net if parse_net(n).version == 4]
    v6 = [parse_net(n) for n in arguments.dummy_net if parse_net(n).version == 6]
    if v4:
        kwargs["dummy_nets_v4"] = v4
    if v6:
        kwargs["dummy_nets_v6"] = v6
    return Mapping(**kwargs)


def _read_text(path: Path) -> str:
    return path.read_bytes().decode("utf-8", "surrogateescape")


def _create(path: Path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    return open(fd, "wb")


def _plural(count: int, word: str) -> str:
    if count == 1:
        return f"1 {word}"
    plural = word + "es" if word.endswith(("s", "ss")) else word + "s"
    return f"{count} {plural}"


def run(arguments: argparse.Namespace, out, err) -> int:
    jobs = plan(arguments)
    mapping = build_mapping(arguments)
    if arguments.map_in is not None:
        mapping.load(arguments.map_in)
        err.write(f"flowmask: warning: {arguments.map_in}: {MAP_WARNING}\n")
    learn = not arguments.keep_names
    if learn:
        for given in arguments.device_name:
            if not names.acceptable(given.encode(), given=True):
                raise Fatal(f"--device-name {given!r} is too short")
            mapping.observe_name(given.encode("utf-8"), given=True)

    for job in jobs:
        try:
            if job.kind == "text":
                text.observe_text(_read_text(job.source), mapping)
            else:
                captures.scan(job.source, mapping, learn_names=learn)
        except captures.CaptureError as error:
            raise Fatal(f"{job.source}: {error}") from None
    mapping.assign()
    masker = mapping.name_masker() if learn else None

    created: list[Path] = []
    try:
        for job in jobs:
            handle = _create(job.target)
            created.append(job.target)
            with handle:
                if job.kind == "text":
                    masked, replaced, lines = text.mask_text(_read_text(job.source), mapping)
                    named = 0
                    if masker:
                        masked, named = masker.mask_text(masked)
                    handle.write(masked.encode("utf-8", "surrogateescape"))
                    job.summary = (
                        f"{_plural(replaced, 'address')} replaced on {_plural(lines, 'line')}"
                    )
                    if masker is not None:  # even when no name was found
                        job.summary += f", {_plural(named, 'device name')} replaced"
                else:
                    stats = captures.mask(job.source, handle, mapping, masker)
                    job.summary = (
                        f"{stats.packets_changed} of {_plural(stats.packets, 'packet')} changed, "
                        f"{_plural(stats.replaced, 'address')} replaced, "
                        + (
                            f"{_plural(stats.names, 'device name')} replaced, "
                            if masker is not None
                            else ""
                        )
                        + f"{_plural(stats.sums_changed, 'checksum')} adjusted"
                    )
                    if stats.meta_names:
                        job.notes.append(
                            f"{_plural(stats.meta_names, 'device name')} replaced in file "
                            "metadata (options and name records)"
                        )
                    if stats.meta_replaced:
                        job.notes.append(
                            f"{_plural(stats.meta_replaced, 'address')} replaced "
                            "in file metadata (interface and name records)"
                        )
                    if stats.partial:
                        job.notes.append(
                            f"{_plural(stats.partial, 'address')} cut off by the "
                            "capture length: the captured bytes were replaced"
                        )
                    if stats.fcs_fixed:
                        job.notes.append(
                            f"{_plural(stats.fcs_fixed, 'frame check sequence')} recomputed"
                        )
                    job.notes.extend(stats.problems)
                    for note, count in sorted(stats.notes.items()):
                        job.notes.append(f"{note} ({_plural(count, 'packet')}, left as it was)")
    except BaseException:
        for path in created:
            with contextlib.suppress(OSError):
                path.unlink()
        raise

    finder = verify.Finder(mapping.clients, masker)
    leftovers: list[verify.Leftover] = []
    for job in jobs:
        if job.kind == "text":
            leftovers += verify.check_text(job.target, finder)
        else:
            leftovers += verify.check_capture(job.target, finder)

    if arguments.map_out is not None:
        mapping.save(arguments.map_out)
        err.write(f"flowmask: warning: {arguments.map_out}: {MAP_WARNING}\n")

    _report(out, jobs, mapping, leftovers, arguments.show_map, learn)
    if leftovers and not arguments.allow_leftovers:
        return EXIT_LEFTOVERS
    return EXIT_OK


def _name(mapping: Mapping, client, show_map: bool) -> str:
    """How a leftover's client or device name is shown: by its dummy."""
    if isinstance(client, names.NameRef):
        label = f"the device name masked as {names.dummy_name(client.index, len(client.real))}"
        real = client.real.decode("utf-8", "replace")
    else:
        label, real = mapping.label(client), str(client)
    return label + (f" ({real})" if show_map else "")


def _report(out, jobs, mapping: Mapping, leftovers, show_map: bool, learn: bool = True) -> None:
    v4 = sum(1 for c in mapping.clients if c.version == 4)
    v6 = len(mapping.clients) - v4
    out.write(f"flowmask {__version__}: {_plural(len(jobs), 'file')}, one mapping\n")
    out.write(f"clients found: {len(mapping.clients)} ({v4} IPv4, {v6} IPv6)")
    if mapping.loaded:
        out.write(f"; {mapping.loaded} pairs reused from --map-in")
    out.write("\n")
    if learn:
        out.write(f"device names found: {len(mapping.names)}")
        if mapping.names_loaded:
            out.write(f"; {mapping.names_loaded} reused from --map-in")
        if mapping.names_skipped:
            out.write(
                f"; {len(mapping.names_skipped)} more left as they are "
                f"(shorter than {names.MIN_LEARNED} characters, all digits, or a factory default)"
            )
        out.write("\n")
    else:
        out.write("device names: kept (--keep-names)\n")
    width = max(len(str(job.source)) for job in jobs)
    for job in jobs:
        out.write(f"  {str(job.source):<{width}} -> {job.target}: {job.summary}\n")
        for note in job.notes:
            out.write(f"      note: {note}\n")
    if not leftovers:
        out.write("leftovers: none\n")
    else:
        what = "a client address or device name" if learn else "a client address"
        verb = "holds" if len(leftovers) == 1 else "hold"
        out.write(f"leftovers: {_plural(len(leftovers), 'place')} still {verb} {what}\n")
        for item in leftovers[:SHOWN_LEFTOVERS]:
            context = f", in {item.context}" if item.context else ""
            name = _name(mapping, item.client, show_map)
            out.write(f"  {item.path} {item.where}: {name}, {item.form}{context}\n")
        if len(leftovers) > SHOWN_LEFTOVERS:
            out.write(f"  ... and {len(leftovers) - SHOWN_LEFTOVERS} more\n")
    if show_map:
        out.write("mapping (real -> dummy; real addresses):\n")
        for client in mapping.clients:
            out.write(f"  {client} -> {mapping.pairs[client]}\n")
        if learn:
            for number, real in enumerate(mapping.names, 1):
                shown = real.decode("utf-8", "replace")
                out.write(f"  {shown} -> {names.dummy_name(number, len(real))}\n")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    arguments = parser.parse_args(argv)
    try:
        return run(arguments, sys.stdout, sys.stderr)
    except (Fatal, MappingError, captures.CaptureError) as error:
        sys.stderr.write(f"flowmask: {error}\n")
        return EXIT_ERROR
    except KeyboardInterrupt:
        sys.stderr.write("flowmask: interrupted; partial outputs were removed\n")
        return EXIT_ERROR
