# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""What every system call file shares: basis names, status codes, the world and a call."""

import copy
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

from ..source import Opened, Request

IMAGE, ASSUMED, SUPPLIED, FORCED, UNMODELLED = "image", "assumed", "supplied", "forced", "unmodelled"

SUCCESS = 0
TIMEOUT = 0x102
PENDING = 0x103  # here: the call has not returned
NAME_EXISTS = 0x40000000
NO_YIELD_PERFORMED = 0x40000024
NO_MORE_FILES = 0x80000006
NO_MORE_ENTRIES = 0x8000001A
PARTIAL_COPY = 0x8000000D
UNSUCCESSFUL = 0xC0000001
NOT_IMPLEMENTED = 0xC0000002
INFO_LENGTH_MISMATCH = 0xC0000004
ACCESS_VIOLATION = 0xC0000005
INVALID_HANDLE = 0xC0000008
INVALID_CID = 0xC000000B
INVALID_PARAMETER = 0xC000000D
NOT_MAPPED_VIEW = 0xC0000019
END_OF_FILE = 0xC0000011
ACCESS_DENIED = 0xC0000022
TYPE_MISMATCH = 0xC0000024
NOT_FOUND = 0xC0000034
NAME_COLLISION = 0xC0000035
MUTANT_NOT_OWNED = 0xC0000046
LIMIT_EXCEEDED = 0xC0000047
CONNECTION_REFUSED = 0xC0000236
PORT_NOT_SET = 0xC0000353
INVALID_ADDRESS = 0xC0000141
PIPE_BROKEN = 0xC000014B
BAD_ARGUMENT = 0xC00000EE  # plus the number of the argument
BAD_COUNT, BAD_TYPE = 0xC00000EF, 0xC00000F1  # first and third argument of a wait

STATUS_NAMES = {
    SUCCESS: "SUCCESS", TIMEOUT: "TIMEOUT", PENDING: "PENDING", NAME_EXISTS: "OBJECT_NAME_EXISTS",
    NO_MORE_FILES: "NO_MORE_FILES", NO_MORE_ENTRIES: "NO_MORE_ENTRIES", PARTIAL_COPY: "PARTIAL_COPY",
    UNSUCCESSFUL: "UNSUCCESSFUL", NOT_IMPLEMENTED: "NOT_IMPLEMENTED",
    INFO_LENGTH_MISMATCH: "INFO_LENGTH_MISMATCH", ACCESS_VIOLATION: "ACCESS_VIOLATION", INVALID_CID: "INVALID_CID",
    END_OF_FILE: "END_OF_FILE", ACCESS_DENIED: "ACCESS_DENIED",
    NOT_FOUND: "OBJECT_NAME_NOT_FOUND", CONNECTION_REFUSED: "CONNECTION_REFUSED",
    PORT_NOT_SET: "PORT_NOT_SET", INVALID_PARAMETER: "INVALID_PARAMETER", 0xC0000017: "NO_MEMORY",
    0xC0000018: "CONFLICTING_ADDRESSES", 0xC000007C: "NO_TOKEN",
    NO_YIELD_PERFORMED: "NO_YIELD_PERFORMED", INVALID_HANDLE: "INVALID_HANDLE", TYPE_MISMATCH: "OBJECT_TYPE_MISMATCH",
    MUTANT_NOT_OWNED: "MUTANT_NOT_OWNED", LIMIT_EXCEEDED: "SEMAPHORE_LIMIT_EXCEEDED",
    INVALID_ADDRESS: "INVALID_ADDRESS", PIPE_BROKEN: "PIPE_BROKEN",
    NOT_MAPPED_VIEW: "NOT_MAPPED_VIEW", **{BAD_ARGUMENT + n: f"INVALID_PARAMETER_{n}" for n in range(1, 6)},
}  # fmt: skip

SELF_PROCESS, SELF_THREAD = (1 << 64) - 1, (1 << 64) - 2
USER_LIMIT = 0x7FFF_FFFF_0000  # first address that a program cannot use
SYNTHETIC_BASE = 0x0000_0300_0000_0000  # memory handed out during the trace
SYNTHETIC_HANDLE = 0x70000
MAX_SIZE = 1 << 30  # hostile code must not make the analysis allocate or loop without end
MAX_DATA = 1 << 20
FREE = 0x10000  # MEM_FREE
STATEFUL = ("event", "semaphore", "mutant")  # kinds of objects whose state World.signals has
CASE_INSENSITIVE, OPEN_IF = 0x40, 0x80  # OBJECT_ATTRIBUTES.Attributes
MAXIMUM_ALLOWED = 0x2000000
_KINDS = {"Key": "key", "KeyEx": "key", "Mutant": "mutant", "Event": "event", "Section": "section", "Semaphore": "semaphore"}


def status_name(status: int) -> str:
    return STATUS_NAMES.get(status, f"{status:#010x}")


@dataclass
class Handle:
    kind: str
    name: str = ""
    position: int = 0
    access: int = 0xFFFFFFFF  # what the handle allows, everything if that is not known
    folder: int = 0  # handle of the image that the name began with, 0 if it was a full name
    section: Optional["Section"] = None  # that the trace made, or that it opened by its name


@dataclass(eq=False)
class Section:
    """Memory that can be mapped again and again.  All handles to it and all views of it share it."""

    size: int
    name: str = ""
    image: bool = False  # made from a program or a DLL: what is written to a view of it stays in that view
    pages: Dict[int, bytes] = field(default_factory=dict)  # offset -> what the trace left there, if that is not all 0
    lost: bool = False  # that was too much to be kept
    runs: Optional[bytes] = None  # what was in it when another process got it as code, None if none did


@dataclass
class Signal:
    """State of an event, a semaphore or a mutant.  All handles to one object share it."""

    kind: str
    count: int = 0  # 1 if the event is set, the count of the semaphore, how often this thread owns the mutant
    exact: bool = False  # False if the trace did not make the object: count is then the least it can be, or that in the image
    limit: int = 0x7FFFFFFF  # highest count of the semaphore
    resets: Optional[bool] = None  # whether a wait that the event ends also clears it, None if not known


@dataclass
class Clipboard:
    """What the trace, or exploration, put into the clipboard.  ``memory`` is what user32.dll gave to the kernel for it."""

    formats: Dict[int, int] = field(default_factory=dict)  # number of a format -> handle, in most cases one of ``memory``
    memory: Dict[int, bytes] = field(default_factory=dict)
    copies: Dict[int, int] = field(default_factory=dict)  # handle -> address that GetClipboardData returned for it
    changes: int = 0


@dataclass
class World:
    """Everything the trace changed outside of the process memory."""

    handles: Dict[int, Handle] = field(default_factory=dict)
    next_handle: int = SYNTHETIC_HANDLE
    files: Dict[str, bytes] = field(default_factory=dict)
    objects: Dict[str, str] = field(default_factory=dict)  # name -> kind
    tags: Dict[int, Optional[int]] = field(default_factory=dict)  # handle to a registry key -> see Opened.tags
    hosts: Dict[str, str] = field(default_factory=dict)  # name -> address that exploration made up
    clipboard: Clipboard = field(default_factory=Clipboard)
    allocations: Dict[int, Tuple[int, int]] = field(default_factory=dict)  # base -> size, protection
    stand_ins: Dict[int, str] = field(default_factory=dict)  # address that was made up -> the function it stands for
    protections: Dict[int, int] = field(default_factory=dict)  # page -> protection
    next_base: int = SYNTHETIC_BASE
    received: Dict[int, int] = field(default_factory=dict)  # socket -> bytes of the supplied reply read
    elapsed: int = 0  # 100 ns units slept or waited
    signals: Dict[int, Signal] = field(default_factory=dict)  # handle -> state of its object
    views: Set[int] = field(default_factory=set)  # allocations that are views of a section
    shared: Dict[int, Tuple[Section, int]] = field(default_factory=dict)  # those of a known one -> it, offset in it
    unmapped: Set[int] = field(default_factory=set)  # regions of the image that are gone, by their start
    freed: Set[int] = field(default_factory=set)  # the same for those that the trace freed, all or in part
    # Memory with MEM_WRITE_WATCH: start -> pages that were reset -> Engine.content at that time
    watched: Dict[int, Dict[int, int]] = field(default_factory=dict)
    closed: Set[int] = field(default_factory=set)  # handles of the image to processes that the trace closed
    # What the trace did to the memory of others: (ID of the process or 0, start, size, first bytes that are there now)
    remote: List[Tuple[int, int, int, bytes]] = field(default_factory=list)
    ended: Dict[int, int] = field(default_factory=dict)  # IDs of processes that the trace ended, 0 if not known -> exit status
    requests: List[Request] = field(default_factory=list)  # that the thread was waiting for when the image was taken
    listed: Set[Tuple[str, str]] = field(default_factory=set)  # folder, and what is looked for: exploration put a file there

    def clone(self) -> "World":
        return copy.deepcopy(self)

    def sections(self) -> Set[Section]:
        """All that still exist: there is a handle to them or a view of them."""
        return {h.section for h in self.handles.values() if h.section} | {section for section, _ in self.shared.values()}


@dataclass
class Answer:
    status: int
    basis: str
    target: str = ""  # object the call is about
    detail: str = ""  # decoded arguments
    stop: str = ""  # reason to end the trace, if the call does not return
    data: Optional[bytes] = None  # bytes that left the process
    data_kind: str = ""
    action: str = ""  # which operation a multi-purpose call performed
    position: int = 0  # where in a file or stream the data was
    registers: Optional[Dict[str, int]] = None  # new registers, if the call does not return to its caller


@dataclass
class Call:
    """One system call: its arguments and typed access to the process memory."""

    name: str
    engine: object
    args: List[int]
    choice: Optional[str] = None  # alternative picked by exploration
    pending: bool = False  # the call the thread was waiting in when the image was taken

    @property
    def world(self) -> World:
        return self.engine.world

    def read(self, address: int, size: int) -> Optional[bytes]:
        return self.engine.read(address, size)

    def write(self, address: int, data: bytes) -> None:
        if address:
            self.engine.write(address, data)

    def u32(self, address: int) -> int:
        data = self.read(address, 4) if address else None
        return struct.unpack("<I", data)[0] if data else 0

    def u64(self, address: int) -> int:
        data = self.read(address, 8) if address else None
        return struct.unpack("<Q", data)[0] if data else 0

    def put64(self, address: int, value: int) -> None:
        self.write(address, struct.pack("<Q", value & (1 << 64) - 1))

    def put32(self, address: int, value: int) -> None:
        self.write(address, struct.pack("<I", value & 0xFFFFFFFF))

    def unicode(self, address: int) -> str:
        """UNICODE_STRING"""
        header = self.read(address, 16) if address else None
        if not header:
            return ""
        length, buffer = struct.unpack("<H6xQ", header)
        data = self.read(buffer, length) if length else b""
        return data.decode("utf-16-le", "replace") if data else ""

    def object_name(self, address: int) -> str:
        """Full name in an OBJECT_ATTRIBUTES structure."""
        header = self.read(address, 24) if address else None
        if not header:
            return ""
        root, name = struct.unpack_from("<QQ", header, 8)
        text = self.unicode(name)
        if root:
            parent, opened = self.world.handles.get(root), self.folder(address)
            known = opened.name if opened and opened.kind == "file" and opened.name else f"<handle {root:#x}>"
            text = (parent.name if parent else known).rstrip("\\") + "\\" + text
        return text

    def folder(self, address: int) -> Optional[Opened]:
        """What a handle of the image stands for, if the name in an OBJECT_ATTRIBUTES structure is relative to it."""
        root = self.root(address)
        return self.engine.source.opened(root) if root else None

    def root(self, address: int) -> int:
        """That handle, also if the trace opened the folder and that name was relative to it."""
        value = self.u64(address + 8) if address else 0
        made = self.world.handles.get(value)
        return made.folder if made else value & ~3 if value < SYNTHETIC_HANDLE else 0

    def known(self, value: int) -> Optional[Handle]:
        """The handle if the trace made it, or if the program had it open to a process that is in the list."""
        made, number = self.world.handles.get(value), value & ~3
        if made or number >= SYNTHETIC_HANDLE or number in self.world.closed:
            return made
        opened = self.engine.source.opened(number)
        return Handle("process", f"pid {opened.pid}", access=opened.access) if opened and opened.pid else None

    def forget(self, value: int) -> None:
        """The program closed the handle."""
        if self.world.handles.pop(value, None) is None and self.known(value):
            self.world.closed.add(value & ~3)

    def pid(self, value: int) -> int:
        """ID of the process that a handle stands for, 0 if it is not known."""
        name = self.handle(value)
        return next((process.pid for process in self.engine.source.processes if name == f"pid {process.pid}"), 0)

    def section(self, name: str) -> Optional[Section]:
        """The one that the trace knows by this name, as long as it exists."""
        return next((s for s in self.world.sections() if name and s.name == key(name)), None)

    def new_handle(self, address: int, kind: str, name: str = "", folder: int = 0) -> int:
        world = self.world
        value = world.next_handle
        world.next_handle += 4
        world.handles[value] = Handle(kind, name, folder=folder)
        self.put64(address, value)
        return value

    def number(self, handle: int) -> int:
        """The handle without its two lowest bits, which do not count, if it is one to an object with a state."""
        known = self.world.handles.get(handle & ~3)
        return handle & ~3 if known and known.kind in STATEFUL else handle

    def signal(self, handle: int, kind: str) -> Signal:
        """State of the object behind a handle.  Copies of the handle have the same one, not one that is equal."""
        return self.world.signals.setdefault(handle & ~3, Signal(kind))

    def handle(self, value: int) -> str:
        if value == SELF_PROCESS:
            return "self"
        if value == SELF_THREAD:
            return "current thread"
        known = self.known(value)
        return (known.name or known.kind) if known else f"<handle {value:#x}>"

    def is_self(self, value: int) -> bool:
        return value == SELF_PROCESS or self.handle(value) == f"pid {self.engine.source.pid}"

    def io_status(self, address: int, status: int, information: int = 0) -> None:
        self.write(address, struct.pack("<QQ", status, information))

    def assume(self, status: int, **more) -> Answer:
        return Answer(status, FORCED if self.choice else ASSUMED, **more)


MODIFY_STATE, SYNCHRONIZE = 2, 0x100000  # what a handle has to allow for a change and for a wait


def granted(kind: str, access: int) -> int:
    """What a handle allows after ``access`` was asked for, as far as a change or a wait needs it."""
    if kind not in STATEFUL:  # what GENERIC_* and MAXIMUM_ALLOWED stand for is not modelled, for a file it is more
        return 0xFFFFFFFF if access & 0xF2000000 else access
    both = MODIFY_STATE | SYNCHRONIZE
    for bit, rights in ((30, MODIFY_STATE), (29, SYNCHRONIZE), (28, both), (25, both)):  # GENERIC_*, MAXIMUM_ALLOWED
        access |= rights if access >> bit & 1 else 0
    return access


def lost(value: int) -> bool:
    """Whether it comes from a register that is not in the image (engine.poison), so that the real value is unknown."""
    return value >> 48 == 0x0BAD


def mapped(c: Call, address: int, size: int) -> bool:
    """Whether the process has memory at all of these addresses.

    Protection is left out: the image only has the one that each range of memory began with.
    """
    end = address + size
    while address < end:
        start, length, _, state, _ = c.engine.extent(address)
        if state == FREE:
            return False
        address = start + length
    return True


def bad_handle(c: Call, handle: int, right: int, kind: str = "") -> Optional[Answer]:
    """The answer if a handle is no good for the call, None if it is or if nothing is known about it."""
    known, status = c.known(handle & ~3), 0
    if handle == SELF_THREAD:  # only asked about by calls that want something else
        status = TYPE_MISMATCH
    elif known is None:
        if SYNTHETIC_HANDLE <= handle < c.world.next_handle:
            # The trace closed it.  Only a copy of a file or the like can still be open: it keeps the two lowest bits
            wrong = not handle & 3 or handle & ~3 in c.world.signals
        else:  # numbers that no handle has
            wrong = (handle >> 32 or not handle & 0x3FC or handle & ~3 in c.world.closed) and not lost(handle)
        status = INVALID_HANDLE if wrong else 0
    elif kind and known.kind != kind:
        status = TYPE_MISMATCH
    elif known.access & right != right:
        status = ACCESS_DENIED
    return Answer(status, IMAGE, c.handle(handle)) if status else None


def key(name: str) -> str:
    return name.lower().rstrip("\\")


def acknowledge(c: Call) -> Answer:
    return c.assume(SUCCESS, target=c.handle(c.args[0]) if c.args[0] else "")


def no_more_entries(c: Call) -> Answer:
    return c.assume(NO_MORE_ENTRIES, target=c.handle(c.args[0]))


def expanded(name: str, folder: Optional[Opened]) -> str:
    """The name from the first directory on, "" if that of the ``folder`` it is relative to is not known."""
    if not name.startswith("<handle"):
        return name
    return folder.name.rstrip("\\") + name.partition(">")[2] if folder and folder.name else ""


# source: ntoskrnl.exe 19041 and 26100 (ObpInsertOrLocateNamedObject; ObpLookupObjectName, which compares the kinds first)
def in_image(c: Call) -> Optional[Tuple[Opened, Answer]]:
    """The object of the image that a NtCreate* or NtOpen* names, and what Windows answers because of it.

    None if there is none, if that is not known, or if the trace has already done something with that name.
    """
    name, kind = c.object_name(c.args[2]), _KINDS[c.name.removeprefix("NtCreate").removeprefix("NtOpen")]
    path = expanded(name, c.folder(c.args[2]))
    if kind == "key" or path[:1] != "\\" or key(name) in c.world.objects:
        return None
    flags, creates, access = c.u32(c.args[2] + 24), c.name.startswith("NtCreate"), c.args[1] & ~MAXIMUM_ALLOWED
    found = c.engine.source.named(path, not flags & CASE_INSENSITIVE)
    if not found:
        return None
    detail = f"{found.kind} {found.name} is in the image"
    if found.kind == "section":
        detail += f", size={found.size:#x}, but views of it are empty here"
    if found.kind == "semaphore":
        detail += f", count={found.count[0]}"
    if found.kind != kind:
        return found, Answer(TYPE_MISMATCH, IMAGE, name, detail)
    if creates and not flags & OPEN_IF:
        return found, Answer(NAME_COLLISION, IMAGE, name, detail)
    # The program was allowed to use it if it did so before.  Else the image does not say whether it may
    sure = found.access and not access & ~found.access
    detail += "" if sure else ", its rights are not checked"
    return found, Answer(NAME_EXISTS if creates else SUCCESS, IMAGE if sure else ASSUMED, name, detail)


def from_image(c: Call) -> Optional[Answer]:
    """Do what in_image says, None if the call has to be answered in another way."""
    found = in_image(c)
    if found and c.choice:  # there is no such object
        c.world.objects[key(found[1].target)] = ""
    if not found or c.choice:
        return None
    if found[1].status < 1 << 31:
        value = c.new_handle(c.args[0], found[0].kind, found[1].target, c.root(c.args[2]))
        if found[0].kind == "section":
            c.world.handles[value].section = c.section(found[0].name) or Section(found[0].size, key(found[0].name))
    return found[1]


def open_object(c: Call) -> Answer:
    there = from_image(c)
    if there:
        return there
    name = c.object_name(c.args[2])
    kind = _KINDS[c.name.removeprefix("NtOpen")]
    if c.choice and c.choice.endswith("exists"):
        c.world.objects[key(name)] = kind
    made = c.section(name) if kind == "section" else None
    if not made and not c.world.objects.get(key(name)):
        return c.assume(NOT_FOUND, target=name)
    value = c.new_handle(c.args[0], kind, name, c.root(c.args[2]))
    c.world.handles[value].section = made
    return c.assume(SUCCESS, target=name)


def create_object(c: Call) -> Answer:
    there = from_image(c)
    if there:
        return there
    name = c.object_name(c.args[2])
    kind = _KINDS[c.name.removeprefix("NtCreate")]
    existed = bool(c.choice and c.choice.endswith("exists")) or bool(name and c.world.objects.get(key(name)))
    if name:
        c.world.objects[key(name)] = kind
    c.new_handle(c.args[0], kind, name, c.root(c.args[2]))
    if kind == "key":
        c.put32(c.args[6], 2 if existed else 1)
        existed = False
    return c.assume(NAME_EXISTS if existed else SUCCESS, target=name or "unnamed")


def object_missing(c: Call) -> Tuple[str, ...]:
    """What if the object that the image has were not there?"""
    found = in_image(c)
    return (f"{found[0].kind} does not exist",) if found else ()


def object_exists(c: Call) -> Tuple[str, ...]:
    """What if the named object that the call wants to open existed, or did not if the image has it?"""
    target = c.object_name(c.args[2])
    return object_missing(c) or ((f"{_KINDS[c.name[6:]]} exists",) if target and not c.world.objects.get(key(target)) else ())
