# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""What the engine needs to know about the process in the image."""

import bisect
import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, FrozenSet, Iterator, List, Optional, Tuple

PAGE = 0x1000
MASK64 = (1 << 64) - 1

# How a page of the process was found in the image
PRESENT = "present"  # bytes come from the image
ZERO = "demand-zero"  # committed private page that was never touched
SWAPPED = "paged out"  # existed, but its bytes are not in the image
ABSENT = "not mapped"  # the process had nothing here

# A process entry that names no shared entry says with this address: work it out from the VAD
VAD_LOOKUP = 0xFFFF_FFFF_0000
FRAME_MASK = 0xFFFF_FFFF_F000  # where a valid or transition entry keeps the physical address

# Not system calls.  The registers of a CPU as VirtualBox writes them into a core dump: DBGFCORECPU in its
# include/VBox/vmm/dbgfcorefmt.h (format 0x00010006), checked on images from version 7.2.12.  In this order:
# general registers, selector of cs, base of fs and gs, cr3, mxcsr, xmm0-15, XSTATE_BV, upper halves of ymm0-15
CPU = struct.Struct("<18Q16xH54xQ16xQ56xQ296xI132x256s96xQ56x256s")
CPU_NAMES = "rax rbx rcx rdx rsi rdi r8 r9 r10 r11 r12 r13 r14 r15 rip rsp rbp eflags".split()
PT_NOTE, VBCPU = 4, 0xB01
# What memory is, as NtQueryVirtualMemory says it.  The last one is a section that no file is behind
MEM_PRIVATE, MEM_MAPPED, MEM_IMAGE, MEM_PAGE_FILE = 0x20000, 0x40000, 0x1000000, 0x8000000
MAX_NOTES = 1 << 20  # enough for 64 CPUs, the most that VirtualBox has


def executable(entry: int) -> bool:
    """Whether a page table entry allows execution."""
    if entry & 1:
        return not entry >> 63
    # The page left the working set but is still in memory.  Windows then keeps its own
    # protection code in bits 5-9 (2, 3, 6 and 7 are the executable ones).
    return bool(entry & 0x40)


# Not a system call.  The bit layout is from the kernel symbols (_MMPTE_PROTOTYPE,
# _MMPTE_TRANSITION) and Volatility 3 get_available_pages, and was checked on images.
def prototype(entry: int, region: "Region", address: int, mask: int) -> int:
    """Where the page table entry is that all processes mapping this page share, or 0.

    ``entry`` is the invalid entry of the process, ``mask`` is MiState.Hardware.InvalidPteMask.
    """
    points = entry & 0x401 == 0x400  # not valid, but naming a shared entry
    if points and entry >> 16 != VAD_LOOKUP:
        # Also right for combined pages, whose entry is not where the VAD would put it
        return (entry if entry & 0x10 else entry ^ mask) >> 16
    if entry and not points:
        return 0  # a page of its own (or outside of the image): the common copy is not it
    first, last = region.prototypes
    where = first + (address - region.start >> 12) * 8
    return where if first and where <= last else 0


def frame(entry: int, mask: int) -> int:
    """Physical address of the page behind a shared page table entry, or 0 if it is not in memory."""
    if entry & 1:
        return entry & FRAME_MASK
    if entry & 0xC00 == 0x800:  # in transition
        return (entry if entry & 0x10 else entry ^ mask) & FRAME_MASK
    return 0


@dataclass
class Processor:
    """What a CPU was doing when the image was taken."""

    number: int
    code: int  # selector of the code segment
    cr3: int
    regs: Dict[str, int]


def processors(read: Callable[[int, int], Optional[bytes]]) -> List[Processor]:
    """The CPUs, if the file has their registers.  ``read`` gives bytes of the file, None behind its end."""
    header = read(0, 64) or bytes(64)
    (table,), (size, count) = struct.unpack_from("<Q", header, 32), struct.unpack_from("<HH", header, 54)
    for index in range(count):
        kind, start, length = struct.unpack("<I4xQ16xQ16x", read(table + index * size, 56) or bytes(56))
        if kind == PT_NOTE and length:
            return list(_notes(read(start, min(length, MAX_NOTES)) or b""))
    return []


def _notes(data: bytes) -> Iterator[Processor]:
    at = number = 0
    while at + 12 <= len(data):
        name, size, kind = struct.unpack_from("<III", data, at)
        start = at + 12 + (name + 3 & ~3)
        if kind == VBCPU and data[at + 12 : at + 12 + name].rstrip(b"\0") == b"VBCPU":
            if CPU.size <= min(size, len(data) - start):
                *general, code, fs, gs, cr3, mxcsr, lower, used, upper = CPU.unpack_from(data, start)
                regs = {**dict(zip(CPU_NAMES, general)), "fs_base": fs, "gs_base": gs, "mxcsr": mxcsr & 0xFFFF}
                regs["eflags"] = regs["eflags"] & 0xCD5 | 0x202
                for index in range(0, 256, 16):
                    high = upper[index : index + 16] if used & 4 else b""  # else they are zero
                    regs[f"ymm{index >> 4}"] = int.from_bytes(lower[index : index + 16] + high, "little")
                yield Processor(number, code, cr3, regs)
            number += 1
        at = start + (size + 3 & ~3)


@dataclass
class Region:
    """One VAD."""

    start: int
    end: int  # exclusive
    protection: str = ""  # Windows style, for example PAGE_EXECUTE_READWRITE
    private: bool = True
    path: str = ""  # backing file, when there is one
    prototypes: Tuple[int, int] = (0, 0)  # first and last page table entry of the shared memory behind it
    watch: Optional[int] = 0  # MEM_WRITE_WATCH: where the kernel marks written pages, 0 if it does not, None if unknown
    deleted: bool = False  # whoever mapped the file deleted it, so there is nothing on the disk to compare with
    kind: int = 0  # MEM_PRIVATE and so on, 0 if unknown
    commit: Optional[int] = None  # bytes that Windows charges for it, None if unknown
    node: int = 0  # preferred NUMA node, counted from 1, 0 if there is none

    @property
    def name(self) -> str:
        return self.path.rsplit("\\", 1)[-1].lower() or "unnamed file"


@dataclass
class Module:
    base: int
    size: int
    name: str  # lower case file name


@dataclass
class Process:
    pid: int
    ppid: int
    name: str
    priority: int = 8  # that its threads begin with
    status: Optional[int] = 0x103  # its exit status, before that STATUS_PENDING, None if that is not known
    ended: bool = False  # a wait for it succeeds

    @property
    def last(self) -> int:
        """What it ends with after the image was taken: what it was about to end with, else 0, because nobody knows."""
        return 0 if self.status in (None, 0x103) else self.status


@dataclass
class Request:
    """A request to a driver (an IRP) that had not ended when the image was taken, and that a thread waits for."""

    index: int  # which of the objects in the wait its end signals, 0 if the wait takes all of them
    driver: str
    major: int  # IRP_MJ_*, what kind of request it is
    minor: int  # for sockets: which one, see nt.request
    code: int  # of a control request
    status: int  # where the program wants the IO_STATUS_BLOCK
    short: bool  # that one is of 32-bit code
    buffer: int  # where the program wants the data, 0 if that is not known
    length: int  # how much data it takes


@dataclass
class ThreadFacts:
    """What the kernel remembers about a thread."""

    pid: int
    tid: int
    teb: int
    status: Optional[int]  # that it ended with, None before
    affinity: int
    priority: int
    base: int  # priority, relative to that of the process
    values: Dict[int, int]  # more answers of NtQueryInformationThread, by class


@dataclass
class Volume:
    """A device that files are on."""

    name: str  # full name of the device
    kind: int  # DeviceType
    traits: int  # Characteristics, and whether a file system is mounted on it, as NtQueryVolumeInformationFile tells it
    system: str = ""  # driver of that file system in lower case, "" if there is none or if it is not known


@dataclass
class Opened:
    """A handle that the process had open."""

    kind: str  # type of the object in lower case
    access: int  # what the handle allows
    thread: Optional[ThreadFacts] = None  # the object, if it is one and can be read
    pid: int = 0  # of the object, if it is a process that is in the list
    name: Optional[str] = None  # full name of the object, "" if it has none, None if that is not known
    disc: str = ""  # device that the file is on, if its file system can only be read
    tags: Optional[int] = None  # a number that programs keep with a handle to a registry key, None if not known
    size: int = 0  # of the memory, if it is a section.  This and the next are only known for objects found by their name
    count: Tuple[int, int] = (0, 0x7FFFFFFF)  # how often it can be taken now, and at most, if it is a semaphore
    volume: Optional[Volume] = None  # that the file is on, or that the object is, if it is a device


@dataclass
class Source:
    """Read-only view of one frozen process.  Subclasses supply ``load_page``."""

    pid: int = 0
    ppid: int = 0
    peb: int = 0
    regions: List[Region] = field(default_factory=list)
    modules: List[Module] = field(default_factory=list)
    processes: List[Process] = field(default_factory=list)
    wow64: bool = False  # a 32-bit program on 64-bit Windows
    peb32: int = 0  # the PEB that its 32-bit code sees
    affinity: int = 1  # processors that its threads may use
    program: int = 0  # address of the program itself, 0 if it is not known.  See rewritten

    def __post_init__(self):
        self.regions.sort(key=lambda r: r.start)
        self._starts = [r.start for r in self.regions]
        self._pages: Dict[int, Tuple[Optional[bytes], str]] = {}

    def load_page(self, address: int) -> Tuple[Optional[bytes], str]:
        raise NotImplementedError

    def page(self, address: int) -> Tuple[Optional[bytes], str]:
        address &= ~(PAGE - 1) & MASK64
        if address not in self._pages:
            self._pages[address] = self.load_page(address)
        return self._pages[address]

    def read(self, address: int, length: int) -> Optional[bytes]:
        """Bytes from the image, or None if any of them is unavailable."""
        out = b""
        while length > 0:
            data, _ = self.page(address)
            if data is None:
                return None
            offset = address & (PAGE - 1)
            chunk = data[offset : offset + length]
            out += chunk
            address += len(chunk)
            length -= len(chunk)
        return out

    def written(self, region: Region) -> Optional[FrozenSet[int]]:
        """Pages of a watched region that were written before the image was taken, None if that is not known."""
        return None if region.watch is None else frozenset()

    def opened(self, handle: int) -> Optional[Opened]:
        """What a handle stood for when the image was taken, None if that is not known."""
        return None

    def named(self, name: str, exact: bool = True) -> Optional[Opened]:
        """The object with this full name, and what all handles of the process to it allow, None if none is known.

        ``exact``: capital and small letters are not the same in the last part of the name."""
        return None

    def drives(self) -> Optional[Tuple[int, bytes, int]]:
        """Drive letters of the process, one bit for each, what kind of drive each of 32 is, and the letters that not all
        processes have.  None if they are not known."""
        return None

    def other(self, pid: int) -> Optional["Source"]:
        """Another process of the image, None if its memory is not known."""
        return None

    def shown(self, address: int) -> Tuple[Optional[bytes], bool]:
        """The page as another process would read it, None if it could not, and whether that is certain."""
        data, state = self.page(address)
        return data, state == PRESENT

    def own_thread(self, teb: int) -> Optional[ThreadFacts]:
        """The thread of the process that has this TEB, None if it is not known."""
        return None

    def region_at(self, address: int) -> Optional[Region]:
        index = bisect.bisect_right(self._starts, address) - 1
        if index >= 0 and address < self.regions[index].end:
            return self.regions[index]
        return None

    def module_at(self, address: int) -> Optional[Module]:
        for module in self.modules:
            if module.base <= address < module.base + module.size:
                return module
        return None

    def is_image_backed(self, address: int) -> bool:
        if self.module_at(address):
            return True
        region = self.region_at(address)
        return bool(region and not region.private and region.path and not region.deleted)

    def rewritten(self, address: int) -> int:
        """If the code at ``address`` came from a file and was changed in memory: how many pages of that module were, 0 if few."""
        return 0

    def is_changed_program(self, address: int) -> bool:
        """The same for the program itself, whose code then does not count as a library.  A DLL still does: code that was put
        into the process may have written all of ntdll.dll anew, to get rid of hooks, and goes on to call it."""
        module = self.module_at(address)
        return module is not None and module.base == self.program and self.rewritten(address) > 0

    def describe(self, address: int) -> str:
        module = self.module_at(address)
        if module:
            return f"{module.name}+{address - module.base:#x}"
        region = self.region_at(address)
        if region and region.deleted:
            return f"{region.name}+{address - region.start:#x}"
        return f"{address:#x}"


class Ended(Source):
    """A process that has ended.  The kernel still knows about it, but its memory is gone."""

    def load_page(self, address):
        return None, SWAPPED
