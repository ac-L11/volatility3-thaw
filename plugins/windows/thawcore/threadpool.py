# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Callbacks that wait in the Windows thread pool.

Code can hand a function to the thread pool and leave: "run this in ten minutes", "run
this when that handle is signaled".  Until then no thread starts, waits or returns there,
so looking at threads cannot find it.  The registration itself lies in the process memory.
"""

import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, Iterator, Optional, Tuple

Reader = Callable[[int, int], Optional[bytes]]

# kind -> (structure, symbol of its function table, both from the ntdll symbols)
KINDS = {
    "timer": ("_TP_TIMER", "TppTimerpCleanupGroupMemberVFuncs"),
    "wait": ("_TP_WAIT", "TppWaitpCleanupGroupMemberVFuncs"),
    "work": ("_TP_WORK", "TppWorkpCleanupGroupMemberVFuncs"),
    "io": ("_TP_IO", "TppIopCleanupGroupMemberVFuncs"),
    "alpc": ("_TP_ALPC", "TppAlpcpCleanupGroupMemberVFuncs"),
}
MEMBER = ("Refcount", "VFuncs", "Callback", "Context", "Pool", "PoolObjectLinks")
# CreateTimerQueueTimer and RegisterWaitForSingleObject register one of these functions.
# Their context holds the caller's function and argument (read from ntdll, build 26100).
WRAPPERS = {"RtlpTpTimerCallback": 1, "RtlpTpWaitCallback": 0}  # -> TimerOrWaitFired
WRAPPED_FUNCTION, WRAPPED_ARGUMENT = 4, 5  # in pointers from the start


@dataclass
class Layout:
    """What the symbols of this ntdll say; all addresses are absolute."""

    tables: Dict[int, str]  # address of a function table -> kind
    member: Dict[str, int]  # field offsets in _TPP_CLEANUP_GROUP_MEMBER
    starts: Dict[str, int]  # kind -> offset of that member in the whole object
    timer: Dict[str, int] = field(default_factory=dict)  # field offsets in _TP_TIMER
    wrappers: Dict[int, int] = field(default_factory=dict)  # address -> TimerOrWaitFired
    width: int = 8  # of a pointer; 32-bit programs have a thread pool of their own


@dataclass
class Registration:
    kind: str
    address: int  # the thread pool object
    callback: int
    arguments: Tuple[Optional[int], ...]  # None: pointer to a callback instance
    armed: Optional[bool] = None  # only known for timers
    due: int = 0  # interrupt time in 100 ns units
    period: int = 0  # milliseconds


def _unpack(read: Reader, address: int, fmt: str):
    data = read(address, struct.calcsize(fmt))
    return struct.unpack(fmt, data)[0] if data else None


def _pointer(read: Reader, layout: Layout, address: int) -> Optional[int]:
    data = read(address, layout.width)
    return int.from_bytes(data, "little") if data else None


def _is_live(read: Reader, layout: Layout, member: int) -> bool:
    """Freed memory and stale copies on stacks are not linked into a pool any more."""
    if not 0 < (_unpack(read, member + layout.member["Refcount"], "<i") or 0) < 1 << 16:
        return False
    links = member + layout.member["PoolObjectLinks"]
    pool = _pointer(read, layout, member + layout.member["Pool"])
    following, previous = _pointer(read, layout, links), _pointer(read, layout, links + layout.width)
    if not pool or not following or not previous or read(pool, 8) is None:
        return False
    return _pointer(read, layout, following + layout.width) == links and _pointer(read, layout, previous) == links


def _candidates(chunks: Iterable[Tuple[int, bytes]], layout: Layout) -> Iterator[Tuple[int, str]]:
    """(address, kind) of every aligned pointer to one of the function tables."""
    # They lie close together, so their upper bytes are one (or rarely two) needles.
    # Of a 32-bit pointer that would leave too little, so search for each one as a whole.
    tables, width = layout.tables, layout.width
    skip = 2 if width == 8 else 0
    needles = {address.to_bytes(width, "little")[skip:] for address in tables}
    for start, data in chunks:
        for needle in needles:
            at = data.find(needle)
            while at >= 0:
                address = start + at - skip
                if at >= skip and not address & (width - 1):
                    kind = tables.get(int.from_bytes(data[at - skip : at - skip + width], "little"))
                    if kind:
                        yield address, kind
                at = data.find(needle, at + 1)


def find(chunks: Iterable[Tuple[int, bytes]], read: Reader, layout: Layout) -> Iterator[Registration]:
    """Registered callbacks in ``chunks``, (address, bytes) pairs of private memory."""
    for pointer, kind in _candidates(chunks, layout):
        member = pointer - layout.member["VFuncs"]
        if not _is_live(read, layout, member):
            continue
        address = member - layout.starts[kind]
        callback = _pointer(read, layout, member + layout.member["Callback"])
        context = _pointer(read, layout, member + layout.member["Context"])
        if not callback or context is None:
            continue
        if callback in layout.wrappers:
            fired = layout.wrappers[callback]
            callback = _pointer(read, layout, context + WRAPPED_FUNCTION * layout.width)
            argument = _pointer(read, layout, context + WRAPPED_ARGUMENT * layout.width)
            if not callback or argument is None:
                continue
            found = Registration(kind, address, callback, (argument, fired))
        else:
            found = Registration(kind, address, callback, (None, context, 0 if kind == "io" else address, 0))
        if kind == "timer" and layout.timer:
            found.armed = bool(_unpack(read, address + layout.timer["Inserted"], "<B"))
            found.due = _unpack(read, address + layout.timer["DueTime"], "<q") or 0
            found.period = _unpack(read, address + layout.timer["Period"], "<I") or 0
        yield found
