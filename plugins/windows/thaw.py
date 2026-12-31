# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.
"""Resume code that was frozen in a Windows memory image and see what it does next."""

import collections
import contextlib
import dataclasses
import functools
import itertools
import logging
import re
import struct
from http.client import HTTPException
from typing import Dict, FrozenSet, Iterator, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers, symbols
from volatility3.framework.configuration import requirements
from volatility3.framework.constants import BANG
from volatility3.framework.layers import elf, resources
from volatility3.framework.objects import utility
from volatility3.framework.symbols.windows import pdbutil
from volatility3.plugins.windows import pslist, threads, vadinfo

vollog = logging.getLogger(__name__)

try:
    from volatility3.plugins.windows.thawcore import engine, explore, pe, source, threadpool, unwind

    MISSING = ""
except ImportError as error:  # unicorn or capstone is not installed
    MISSING = str(error)

USER_LIMIT = 1 << 47
KERNEL_MASK = (1 << 48) - 1  # Volatility drops the upper 16 bits of kernel addresses
USER_MODE = 1
MAX_QUEUED = 16  # functions in the queue of a thread that are shown
VAD_IMAGE, UNNAMED = 2, "\\unnamed image"
FILE_OBJECT, IRP = 5, 6  # IO_TYPE_FILE and IO_TYPE_IRP, what a _FILE_OBJECT and an _IRP start with
SYNCHRONOUS_IO = 2  # in _FILE_OBJECT.Flags: calls wait for the end of their requests
SHORT_STATUS = 0x10  # in _IRP.AllocationFlags: the IO_STATUS_BLOCK is one of 32-bit code
MAX_WAIT, MAX_REQUESTS = 64, 256  # objects in a wait, and requests of a thread that are looked at
NAMED = 2  # _OBJECT_HEADER.InfoMask: the object has a name
MOUNTED, IS_MOUNTED = 1, 0x20  # in _VPB.Flags, and in what a program is told about the device
BUCKETS, MAX_LISTED = 37, 4096  # lists in an _OBJECT_DIRECTORY, and objects in one of them that are looked at
MAX_TABLES = 4096  # pages of a handle table, of 256 handles each
READ_ONLY = "\\filesystem\\cdfs"  # file system of CDs and DVDs, which never writes.  Others can, and may not say so here
UNREADABLE = (exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError, ValueError, TypeError)
# Modules that are known to run code from private memory in healthy processes
COMPILERS = {"clr.dll", "coreclr.dll", "jvm.dll", "mpengine.dll", "jscript9.dll", "chakra.dll", "msedge.dll", "chrome.dll", "xul.dll"}
WOW64_CPU_SLOT = 0x1480 + 8  # TEB.TlsSlots[1]
STATE_RUNNING, STATE_TERMINATED, STATE_WAITING = 2, 4, 5
WAIT_SUSPENDED = 5  # the reason of a wait
KERNEL_CODE = 0x10  # selector of the code segment
MIN_REWRITTEN = 16  # executable pages of a DLL.  Browsers and .NET change up to 3 of one in healthy processes
RECOVERED = "all registers recovered"
UNHANDLED = "the program did not handle the exception"


class CannotRun(Exception):
    """A thread cannot be started, and why."""


class VolatilitySource(source.Source if not MISSING else object):
    """One process of the image, as seen by the engine."""

    def __init__(self, layer, physical, pte_mask, donors, opened, own_thread, other=lambda pid: None, later=None,
                 named=lambda name, exact: None, drives=lambda: None, owner=lambda physical: None, **known):  # fmt: skip
        self._layer = layer
        self._later = later  # function: regions and modules, when finding them is put off until they are needed
        self._physical = physical
        self._pte_mask = pte_mask  # None: unknown, so shared page table entries cannot be decoded
        self._donors = donors  # function: module -> layers of processes that share it
        self.opened = functools.lru_cache(256)(opened)  # function: handle -> what it stands for
        self.named = functools.lru_cache(256)(named)  # function: full name of an object -> the object
        self.drives = functools.lru_cache(1)(drives)  # function: the drive letters
        self._owner = owner  # function: physical address -> where the page table entry is that the kernel keeps for this page
        self.own_thread = functools.lru_cache(256)(own_thread)  # function: TEB -> what the kernel knows about the thread
        self.other = functools.lru_cache(8)(other)  # function: ID -> another process
        self._shared: Dict[int, List] = {}
        self._read_only: Dict[int, List[Tuple[int, int]]] = {}
        self._written: Dict[int, Optional[FrozenSet[int]]] = {}
        self._changed: Dict[int, bool] = {}
        self._rewritten: Dict[int, int] = {}
        self.moved = None  # function: address of an image -> whether ntdll had to change its code.  None: do not look for changes
        self.program = 0  # address of the program itself, 0 if it is not known.  See rewritten
        self.borrowed = 0
        self.process: Optional["engine.Process"] = None
        self.requests: Optional[List[Tuple[int, "source.Request"]]] = None  # see Thaw._pending
        super().__init__(**known)

    def load_page(self, address):
        if not self._layer.minimum_address <= address < USER_LIMIT:
            return None, source.ABSENT
        entry = 1  # the page table points outside of the image, or is not in use itself
        try:
            if not self._misread(self._layer, address):
                if self._is_on_its_way(address):
                    return None, source.SWAPPED
                return self._layer.read(address, source.PAGE), source.PRESENT
        except exceptions.PagedInvalidAddressException as error:
            entry = error.entry
        except exceptions.InvalidAddressException:
            pass
        region = self.region_at(address)
        if region is None:
            # Outside of all VADs only the shared user data page is legitimate
            return None, source.ABSENT
        data = self._from_section(region, address, entry)
        if data:
            return data, source.PRESENT
        module = self.module_at(address)
        if module:
            data = self._borrow(module, address) if data is None else None
            return (data, source.PRESENT) if data else (None, source.SWAPPED)
        # A committed private page without a frame or page file address was never written
        if region.private and entry >> 12 == 0 and not entry & 0xC01:
            return bytes(source.PAGE), source.ZERO
        return None, source.SWAPPED

    # Not a system call.  The protection codes are from the kernel symbols (_MMPTE_SOFTWARE), see source.executable
    def shown(self, address):
        data, state = self.page(address)
        here = address & -source.PAGE
        try:
            entry, left = self._layer._translate_entry(here)
            if left > 11 and not entry & 1:  # see _misread
                return data, False
        except exceptions.PagedInvalidAddressException as error:
            entry = error.entry
        code, shared = entry >> 5 & 0x1F, entry & 0x401 == 0x400
        if not entry:  # never touched, so that it has the protection that the range began with
            region = self.region_at(here)
            closed = region and ("NOACCESS" in region.protection or "GUARD" in region.protection)
        elif entry & 1 or shared and entry >> 16 != source.VAD_LOOKUP:  # else the protection is in the shared entry
            closed = False
        else:  # no access or given back, or a guard page
            closed = not code & 7 or code & 0x18 == 0x10
        if closed:
            return None, False
        if not entry or shared:
            return data, state == source.PRESENT
        return data, self._layer.is_valid(here)  # else its own page is not in the image

    def _find_ranges(self):
        later, self._later = self._later, None
        if later:
            with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
                self.regions, self.modules = later()
            self.__post_init__()

    def region_at(self, address):
        self._find_ranges()
        return super().region_at(address)

    def module_at(self, address):
        self._find_ranges()
        return super().module_at(address)

    @staticmethod
    def _misread(layer, address) -> bool:
        """Whether Volatility would read something else than this page.

        Windows takes page tables away from a process that sleeps for long.  Their entries stay, without the bit
        that makes them valid.  Another bit of such an entry is a part of its protection, but Volatility takes it
        for the mark of a page of 2 MB, and reads whatever is next to the page table.
        """
        entry, left = layer._translate_entry(address)
        return left > 11 and not entry & 1

    def _is_on_its_way(self, address) -> bool:
        """Whether Windows was reading this page of the process from the disk.  Until it has come, something else is in its place."""
        return not self._layer._translate_entry(address)[0] & 1 and self._owner(self._layer.translate(address)[0]) == 0

    def _from_section(self, region, address, entry) -> Optional[bytes]:
        """The page Windows would give the process again, through the shared page table entry.

        In the image of a running computer, this entry may be older than what is in the page: Windows has used the page
        for something else since.  So the kernel must say that the page still belongs to the entry.  If it does not, the
        result is empty: other processes got the same page from this entry, so theirs is not better.
        """
        shared = self._shared_entry(region, address, entry)
        if shared is None:
            return None
        physical = source.frame(shared, self._pte_mask)
        if physical and self._owner(physical) != source.prototype(entry, region, address, self._pte_mask):
            return b""
        return self._read_quietly(self._physical, physical, source.PAGE) if physical else None

    def _borrow(self, module, address) -> Optional[bytes]:
        """Read-only image pages are the same in every process that maps the file."""
        if module.base not in self._read_only:
            self._read_only[module.base] = []  # the header page itself may be missing
            self._shared[module.base] = self._donors(module)
            read = self._read_quietly
            for layer in [self._layer] + self._shared[module.base]:
                ranges = pe.read_only_ranges(lambda a, n, layer=layer: read(layer, a, n), module.base)
                if ranges:
                    self._read_only[module.base] = ranges + [(module.base, module.base + source.PAGE)]
                    break
        if not any(start <= address < end for start, end in self._read_only[module.base]):
            return None
        for layer in self._shared[module.base]:
            with contextlib.suppress(exceptions.InvalidAddressException):
                if not self._misread(layer, address):
                    data = layer.read(address, source.PAGE)
                    self.borrowed += 1
                    return data
        return None

    def written(self, region) -> Optional[FrozenSet[int]]:
        if region.start not in self._written:
            size = region.end - region.start
            marks = region.watch and self._read_quietly(self._layer, region.watch, (size >> 12) + 7 >> 3)
            self._written[region.start] = frozenset(self._marked(region.start, size, marks)) if marks else None
        return self._written[region.start]

    def _marked(self, start, size, marks) -> Iterator[int]:
        """Windows marks a page when it leaves the working set.  While it is there, its page table entry tells.

        Checked in the kernel itself: NtGetWriteWatch and MiCaptureWriteWatchDirtyBit of builds 19041 and 26100.
        """
        for index, byte in enumerate(marks):
            for bit in range(8) if byte else ():
                if byte >> bit & 1:
                    yield start + (8 * index + bit) * source.PAGE
        for chunk, length, _, _, _ in self._layer.mapping(start, size, ignore_errors=True):
            for page in range(chunk, chunk + length, source.PAGE):
                entry = self._layer._translate_entry(page)[0]
                if entry & 1 and entry & 0x42:  # valid, and written to or open for writes
                    yield page

    def rewritten(self, address):
        if self.moved is None or not self._is_changed(address & -source.PAGE):
            return 0
        module = self.module_at(address)
        if module is None or module.size > 1 << 32:  # no image is larger: a file that is mapped as data, or the VAD is damaged
            return 0
        if module.base not in self._rewritten:
            count = sum(map(self._is_changed, range(module.base, module.base + module.size, source.PAGE)))
            # In healthy processes, only SppExtComObj.Exe was seen to change itself: 2 pages, and no thread was on them
            enough = module.base == self.program or count >= MIN_REWRITTEN
            self._rewritten[module.base] = count if enough and not self.moved(module.base) else 0
        return self._rewritten[module.base]

    # Not a system call.  Checked on images: it agrees with what the kernel says about each frame (_MMPFN.u4.PrototypePte),
    # but for a process that was cloned, as Windows does to report a crash.  The clones share all pages, so only this finds them
    def _is_changed(self, page: int) -> bool:
        """Whether the process can run this page of a file, and has a copy of its own, which it gets when the page is written to."""
        if page not in self._changed:
            changed = False
            with contextlib.suppress(exceptions.InvalidAddressException):
                entry, left = self._layer._translate_entry(page)
                if left <= 11 and source.executable(entry):  # else see _misread, and large pages are not copied
                    if entry & 1:
                        shared = self._shared_entry(self.region_at(page), page)
                        changed = shared is not None and source.frame(shared, self._pte_mask) != entry & source.FRAME_MASK
                    else:  # out of the working set.  The entry leads to a copy, in memory or in a page file, or names the shared one
                        changed = entry >> 12 > 0 and not entry & 0x400
            self._changed[page] = changed
        return self._changed[page]

    def _shared_entry(self, region, address, entry=0) -> Optional[int]:
        """The page table entry that all processes with this file share, None if it is not known."""
        where = source.prototype(entry, region, address, self._pte_mask) if region and self._pte_mask is not None else 0
        shared = self._read_quietly(self._layer, where, 8) if where else None
        return struct.unpack("<Q", shared)[0] if shared else None

    @staticmethod
    def _read_quietly(layer, address, length) -> Optional[bytes]:
        with contextlib.suppress(exceptions.InvalidAddressException):
            return layer.read(address, length)
        return None


class Thaw(interfaces.plugins.PluginInterface):
    """Resumes injected code from a memory image and records its system calls,
    including what it would do if missing files, keys or hosts were there."""

    _required_framework_version = (2, 22, 0)
    _version = (1, 0, 0)
    _cpus: Optional[List["source.Processor"]] = None
    _met = False  # whether the thread that --tid asks for was in a list
    _unable = 0  # threads that could not be started, of those that nobody asked for
    _ordinary = 0  # threads of the process that nothing is suspicious about
    _told = False  # whether a reason was given for a thread of the process

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel64"]
            ),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.VersionRequirement(name="threads", component=threads.Threads, version=(3, 0, 0)),
            requirements.VersionRequirement(name="vadinfo", component=vadinfo.VadInfo, version=(2, 0, 0)),
            requirements.VersionRequirement(name="pdbutil", component=pdbutil.PDBUtility, version=(1, 0, 0)),
            requirements.ListRequirement(
                name="pid", element_type=int, optional=True,
                description="Process IDs to include (all other processes are excluded)",
            ),
            requirements.IntRequirement(name="tid", optional=True, description="Trace only this thread"),
            requirements.IntRequirement(
                name="entry", optional=True,
                description="Start at this address on a borrowed thread (needs --pid) instead of looking for suspicious threads",
            ),
            requirements.BooleanRequirement(
                name="fresh", optional=True, default=False,
                description="Run threads from their start address instead of resuming them",
            ),
            requirements.IntRequirement(
                name="branches", optional=True, default=12,
                description="Number of what-if branches per thread, 0 to disable",
            ),
            requirements.IntRequirement(
                name="depth", optional=True, default=3, description="How many answers a branch may flip in a row"
            ),
            requirements.URIRequirement(
                name="reply", optional=True,
                description="File with the bytes a server sends, used as the answer on every connection",
            ),
            requirements.IntRequirement(
                name="budget", optional=True, default=3_000_000, description="Basic blocks to execute per trace"
            ),
            requirements.BooleanRequirement(
                name="all-events", optional=True, default=False,
                description="Show every event of a branch, not only behaviour that is new",
            ),
            requirements.BooleanRequirement(
                name="dump", optional=True, default=False,
                description="Save unpacked code and data the code tried to write or send",
            ),
            requirements.BooleanRequirement(
                name="symbols-only", optional=True, default=False,
                description="Only download the symbols this image needs, for a later run without a network",
            ),
        ]  # fmt: skip

    # --- reading the process ------------------------------------------------------------

    def _regions(self, process) -> List["source.Region"]:
        kernel = self.context.modules[self.config["kernel"]]
        protections = vadinfo.VadInfo.protect_values(self.context, kernel.layer_name, kernel.symbol_table_name)
        regions = []
        for vad in process.get_vad_root().traverse():
            with contextlib.suppress(exceptions.InvalidAddressException):
                path = vad.get_file_name()
                regions.append(
                    source.Region(
                        int(vad.get_start()), int(vad.get_end()) + 1,
                        vad.get_protection(protections, vadinfo.winnt_protections),
                        bool(vad.get_private_memory()), path if isinstance(path, str) else self._unnamed(vad),
                        self._prototypes(vad), self._watch(kernel, vad), self._deleted(vad),
                        *self._charge(vad),
                    )
                )  # fmt: skip
        return regions

    @staticmethod
    def _prototypes(vad) -> Tuple[int, int]:
        """First and last shared page table entry of a mapped file or section."""
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):  # short VADs have none
            if not vad.get_private_memory():
                return int(vad.FirstPrototypePte), int(vad.LastContiguousPte)
        return 0, 0

    @staticmethod
    def _watch(kernel, vad) -> Optional[int]:
        """See ``Region.watch``."""
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):  # older versions have no such flag
            node = vad.Core if vad.has_member("Core") else vad
            flags = node.u.PrivateVadFlags
            if not vad.get_private_memory() or not int(flags.WriteWatch):
                return 0
            block = int(node.EventList if node.has_member("EventList") else node.u5.EventList)
            for _ in range(8):  # one block for each purpose
                event = kernel.object("_MI_VAD_EVENT_BLOCK", block & ~0xF, absolute=True)
                if int(event.WaitReason) & 4:
                    large = int(flags.PageSize) or int(flags.FixedLargePageSize)
                    return None if large else int(event.BitMap.Buffer) or None
                block = int(event.Next)
        return None

    @staticmethod
    def _deleted(vad) -> bool:
        """Whether the file of a mapping was deleted through the handle that the mapping was made with.

        The loader and CreateProcess open files without the right to delete them, and an update that deletes a
        file has a handle of its own.  So this is not true of the files of ordinary programs.
        """
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):  # short VADs have no file
            if not vad.get_private_memory():
                file = vad.Subsection.ControlArea.FilePointer.dereference().cast("_FILE_OBJECT")
                return int(file.Type) == FILE_OBJECT and int(file.DeletePending) == 1
        return False

    @staticmethod
    def _charge(vad) -> Tuple[int, Optional[int], int]:
        """``Region.kind``, ``commit`` and ``node``, read like MmQueryVirtualMemory of builds 19041 and 26100 does."""
        kind = 0
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
            node = vad.Core if vad.has_member("Core") else vad
            if vad.get_private_memory():
                kind = source.MEM_PRIVATE
            elif int(node.u.VadFlags.VadType) == VAD_IMAGE:
                kind = source.MEM_IMAGE
            else:
                kind = source.MEM_MAPPED if int(vad.Subsection.ControlArea.FilePointer.Object) else source.MEM_PAGE_FILE
            # Windows 11 has 32 bits of the number in one place, before that it was 31
            low, bits = (node.CommitCharge, 32) if node.has_member("CommitCharge") else (node.u1.VadFlags1.CommitCharge, 31)
            pages = int(node.CommitChargeHigh) << bits | int(low)
            # The highest numbers mean that it is charged in another way
            return kind, pages << 12 if pages < 0x7_FFFF_FFFD else 0, int(node.u.VadFlags.PreferredNode)
        return kind, None, 0

    def _pte_mask(self) -> Optional[int]:
        """Bits that are inverted in page table entries that are not valid (differs between machines)."""
        kernel = self.context.modules[self.config["kernel"]]
        try:
            state = kernel.object("_MI_SYSTEM_INFORMATION", kernel.get_symbol("MiState").address)
            return int(state.Hardware.InvalidPteMask)
        except (exceptions.SymbolError, AttributeError):
            return 0  # an older Windows without this protection
        except exceptions.InvalidAddressException:
            return None

    def _owner(self, physical: int) -> Optional[int]:
        """Where the page table entry is that a page of memory belongs to, None if it is not known, 0 if what is in the page
        does not belong there yet, because Windows was still reading it from the disk."""
        kernel = self.context.modules[self.config["kernel"]]
        with contextlib.suppress(*UNREADABLE):
            frames = kernel.object("pointer", kernel.get_symbol("MmPfnDatabase").address)
            place = int(frames) + (physical >> 12) * kernel.get_type("_MMPFN").size
            frame = kernel.object("_MMPFN", place, absolute=True)
            return 0 if int(frame.u3.e1.ReadInProgress) else int(frame.PteAddress) & ~7  # the lowest bit is a lock
        return None

    @staticmethod
    def _is_protected(process) -> bool:
        """Whether it is a protected process, which takes a signature that Microsoft has allowed for this, or that is not known.

        Ordinary processes cannot write to its memory.  sppsvc.exe is protected, and decrypts its own code while it runs."""
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
            return int(process.Protection.Type) != 0
        return True

    @staticmethod
    def _is_moved(process, base: int) -> bool:
        """Whether an image is not where Windows has put it for all processes, because something else was there, or that is not known.

        ntdll then corrects every address in its code, most of all in that of 32-bit DLLs, and so changes the pages."""
        for vad in process.get_vad_root().traverse():
            with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
                if int(vad.get_start()) == base:
                    return int(vad.Subsection.ControlArea.Segment.BasedAddress) != base
        return True

    @staticmethod
    def _unnamed(vad) -> str:
        """An image keeps being one when the page with its file name has left the memory."""
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
            node = vad.Core if vad.has_member("Core") else vad
            if int(node.u.VadFlags.VadType) == VAD_IMAGE:
                return UNNAMED
        return ""

    @staticmethod
    def _modules(regions) -> List["source.Module"]:
        """Mapped images.  Taken from the VADs, so unlinking a DLL does not hide it.

        One of a deleted file is not a module: like other hidden code, it is what Thaw looks at."""
        return [
            source.Module(r.start, r.end - r.start, r.name)
            for r in regions
            if r.path and "EXECUTE" in r.protection and not r.deleted
        ]

    def _load(self, process, processes, later=False) -> "VolatilitySource":
        """``later``: walking the VADs takes a third of a second, and many questions about another process need none."""
        pid = int(process.UniqueProcessId)

        def donors(module):
            found = []
            for other in processes:
                if other.UniqueProcessId == pid or len(found) == 16:
                    continue
                with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
                    if module.base not in self._images(other):
                        continue
                    if self._images(other)[module.base] == module.name:
                        found.append(self.context.layers[other.add_process_layer()])
            return found

        listed = [
            source.Process(
                int(p.UniqueProcessId), int(p.InheritedFromUniqueProcessId),
                utility.array_to_string(p.ImageFileName, errors="replace"), self._priority(p), *self._end(p),
            )
            for p in processes
        ]  # fmt: skip
        layer = self.context.layers[process.add_process_layer()]

        def ranges():
            regions = self._regions(process)
            modules = self._modules(regions)
            for module in modules:
                if module.name == UNNAMED[1:]:
                    read = lambda address, length: VolatilitySource._read_quietly(layer, address, length)  # noqa: E731
                    module.name = pe.export_name(read, module.base).lower() or module.name
            return regions, modules

        regions, modules = ([], []) if later else ranges()
        src = VolatilitySource(
            layer, self.context.layers[layer.config["memory_layer"]], self._pte_mask(), donors,
            functools.partial(self._opened, process), functools.partial(self._own_thread, process), self._other,
            ranges if later else None, functools.partial(self._named, process, functools.lru_cache(64)(self._listed)),
            functools.partial(self._drives, process), self._owner, pid=pid, ppid=int(process.InheritedFromUniqueProcessId), peb=int(process.Peb),
            regions=regions, modules=modules, processes=listed, wow64=bool(process.get_is_wow64()),
            **self._basic(process),
        )  # fmt: skip
        if not self._is_protected(process):
            src.moved = functools.partial(self._is_moved, process)
            src.program = int(process.SectionBaseAddress)  # the program can write to the one in the PEB, but not to this
        return src

    @staticmethod
    def _basic(process) -> Dict[str, int]:
        """What NtQueryInformationProcess tells besides.  The processors are those of the first group."""
        found = {}
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
            found["affinity"] = int(process.Pcb.Affinity.Bitmap[0])
            if process.get_is_wow64():
                found["peb32"] = int(process.get_wow_64_process().Peb)
        return found

    def _other(self, pid: int) -> Optional["source.Source"]:
        """Another process of the image.  One that has ended has no memory any more."""
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
            for process in self._processes:
                if int(process.UniqueProcessId) == pid and not int(process.ExitTime.QuadPart):
                    return self._load(process, self._processes, later=True)
                if int(process.UniqueProcessId) == pid:
                    ppid, wow64 = int(process.InheritedFromUniqueProcessId), bool(process.get_is_wow64())
                    return source.Ended(pid=pid, ppid=ppid, peb=int(process.Peb), wow64=wow64, **self._basic(process))
        return None

    @staticmethod
    def _end(process) -> Tuple[Optional[int], bool]:
        """Exit status, None if it is not in the image, and whether a wait for the process succeeds."""
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
            return int(process.ExitStatus) & 0xFFFFFFFF, bool(process.Pcb.Header.SignalState)
        return None, False

    @staticmethod
    def _priority(process) -> int:
        """What new threads of the process begin with, or what is normal if that is not in the image."""
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
            return int(process.Pcb.BasePriority)
        return 8

    # Not system calls.  The layout is from the kernel symbols and Volatility 3 windows.handles
    def _opened(self, process, value: int) -> Optional["source.Opened"]:
        """What one handle of the process stands for.  A thread uses few of them, and reading all takes half a minute."""
        kernel = self.context.modules[self.config["kernel"]]
        with contextlib.suppress(exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError):
            code = int(process.ObjectTable.TableCode)
            table, level = code & ~7, code & 7
            span = 0x400 << 9 * level  # handles below one table: a page has 256 entries, or 512 tables
            if value >= span or not value & 0x3FC:  # the first entry of a page is not for a handle
                return None
            for _ in range(level):
                span >>= 9
                table = int(kernel.object("unsigned long long", offset=table + value // span * 8, absolute=True))
                value %= span
            entry = kernel.object("_HANDLE_TABLE_ENTRY", offset=table + value * 4, absolute=True)
            where = int(entry.ObjectPointerBits) << 4
            header = kernel.object("_OBJECT_HEADER", offset=where, absolute=True)
            kind = self._kind(kernel, header, where)
            known = self._about(header.Body.cast("_ETHREAD")) if kind == "thread" else None
            same = lambda process: not (process.vol.offset ^ header.Body.vol.offset) & KERNEL_MASK  # noqa: E731
            pid = next((int(p.UniqueProcessId) for p in self._processes if same(p)), 0) if kind == "process" else 0
            found = source.Opened(kind, int(entry.GrantedAccessBits), known, pid)
            self._name(kernel, header.Body, found)
            return found
        return None

    @staticmethod
    def _kind(kernel, header, where: int) -> str:
        """Type of the object, whose header is at ``where``, in lower case."""
        index = int(header.TypeIndex)
        if kernel.has_symbol("ObHeaderCookie"):  # since Windows 10
            cookie = kernel.object("unsigned char", offset=kernel.get_symbol("ObHeaderCookie").address)
            index ^= int(cookie) ^ where >> 8 & 0xFF
        slot = kernel.object("unsigned long long", offset=kernel.get_symbol("ObTypeIndexTable").address + 8 * index)
        return str(kernel.object("_OBJECT_TYPE", offset=int(slot), absolute=True).Name.String).lower()

    def _named(self, process, listed, path: str, exact: bool) -> Optional["source.Opened"]:
        """The object with this full name.  ``listed``: _listed, which is slow and so remembers what it found."""
        kernel = self.context.modules[self.config["kernel"]]
        with contextlib.suppress(*UNREADABLE):
            first = int(kernel.object("unsigned long long", offset=kernel.get_symbol("ObpRootDirectoryObject").address))
            for _ in range(16):  # links in it, which could lead to each other
                where, names = first, [name for name in path.split("\\") if name]
                for index, name in enumerate(names, 1):
                    last, found = index == len(names), listed(where)
                    if name not in found and not (last and exact):
                        name = next((other for other in found if other.lower() == name.lower()), name)
                    if name not in found:
                        return None
                    where = found[name]
                    header = kernel.object("_OBJECT_HEADER", offset=where, absolute=True)
                    kind = self._kind(kernel, header, where)
                    if kind == "symboliclink":
                        path = "\\".join([str(header.Body.cast("_OBJECT_SYMBOLIC_LINK").LinkTarget.String), *names[index:]])
                        break
                    if last:
                        return self._found(process, kernel, header, where, kind, "\\" + "\\".join(names))
                    if kind != "directory":
                        return None
                    where = int(header.Body.vol.offset)
                else:
                    return None
        return None

    # Not a system call.  Checked in the kernel itself: ObQueryDeviceMapInformation of builds 19041 and 26100, and what they
    # call to find the map: ObpReferenceDeviceMap and ObpReferenceCurrentDeviceMap
    def _drives(self, process) -> Optional[Tuple[int, bytes, int]]:
        """See Source.drives.  A thread that acts for another user could have other letters."""
        kernel = self.context.modules[self.config["kernel"]]
        read = lambda where: kernel.object("_DEVICE_MAP", offset=where, absolute=True)  # noqa: E731
        with contextlib.suppress(*UNREADABLE):
            # The lowest bits count references in some builds.  It is 0 until the process first needs it
            where = int(kernel.object("unsigned long long", offset=process.DeviceMap.vol.offset, absolute=True)) & KERNEL_MASK & ~15
            if not where:
                return None
            own = read(where)
            letters, kinds = int(own.DriveMap), bytes(map(int, own.DriveType))
            if own.has_member("GlobalDeviceMap"):
                other = int(own.GlobalDeviceMap) & KERNEL_MASK
            else:
                folder = own.GlobalDosDevicesDirectory
                other = int(folder.DeviceMap) & KERNEL_MASK if int(folder) else 0
            if other in (0, where):  # it is the one of all processes itself
                return letters, kinds, 0
            shared = read(other)
            kinds = bytes(mine if letters >> i & 1 else int(shared.DriveType[i]) for i, mine in enumerate(kinds))
            return letters | int(shared.DriveMap), kinds, letters
        return None

    @staticmethod
    def _volume(kernel, where: int, name: Optional[str]) -> Optional["source.Volume"]:
        """What a program is told about the device whose _DEVICE_OBJECT is there, None if that cannot be read."""
        found = None
        with contextlib.suppress(*UNREADABLE):
            device = kernel.object("_DEVICE_OBJECT", offset=where & KERNEL_MASK, absolute=True)
            mounted = int(device.Vpb) and int(device.Vpb.Flags) & MOUNTED
            found = source.Volume(name or "", int(device.DeviceType), int(device.Characteristics) | (IS_MOUNTED if mounted else 0))
            if mounted:
                found.system = str(device.Vpb.DeviceObject.DriverObject.DriverName.String).lower()
        return found

    @classmethod
    def _found(cls, process, kernel, header, where: int, kind: str, name: str) -> Optional["source.Opened"]:
        if kind == "device":
            return source.Opened(kind, 0, name=name, volume=cls._volume(kernel, int(header.Body.vol.offset), name))
        found = source.Opened(kind, cls._allowed(process, kernel, where), name=name)
        if kind == "section":
            section = header.Body.cast("_SECTION")
            if int(section.u.Flags.Image):  # a program or a DLL, of which no view can be made here
                return None
            found.size = int(section.SizeOfSection)
        if kind == "semaphore":
            semaphore = header.Body.cast("_KSEMAPHORE")
            found.count = int(semaphore.Header.SignalState), int(semaphore.Limit)
        return found

    @staticmethod
    def _allowed(process, kernel, where: int) -> int:
        """What the handles of the process to the object allow, all together, 0 if it has none."""
        entry, layer, allowed = kernel.get_type("_HANDLE_TABLE_ENTRY"), kernel.context.layers[kernel.layer_name], 0
        shift = entry.vol.members["ObjectPointerBits"][1].vol.start_bit
        with contextlib.suppress(*UNREADABLE):
            code = int(process.ObjectTable.TableCode)
            tables, level = [code & ~7], code & 7
            for _ in range(level):  # each has the addresses of 512 others, those that are not in use are 0
                pages = [VolatilitySource._read_quietly(layer, table & KERNEL_MASK, source.PAGE) for table in tables]
                tables = [table for page in pages if page for table in struct.unpack("<512Q", page) if table][:MAX_TABLES]
            for table in tables:
                page = VolatilitySource._read_quietly(layer, table & KERNEL_MASK, source.PAGE) or b""
                for first, second in struct.iter_unpack("<2Q", page[16:]):  # the first one is not for a handle
                    if (first >> shift << 4 ^ where) & KERNEL_MASK == 0:
                        allowed |= second & 0x1FFFFFF
        return allowed

    def _listed(self, directory: int) -> Dict[str, int]:
        """Names in a directory of the kernel -> where the headers of these objects are.  Those that cannot be read are left out."""
        kernel, found = self.context.modules[self.config["kernel"]], {}
        before = kernel.get_type("_OBJECT_HEADER").relative_child_offset("Body")
        for bucket in range(BUCKETS):
            with contextlib.suppress(*UNREADABLE):
                entry = kernel.object("_OBJECT_DIRECTORY", offset=directory & KERNEL_MASK, absolute=True).HashBuckets[bucket]
                for _ in range(MAX_LISTED):
                    if not int(entry):
                        break
                    where = (int(entry.Object) & KERNEL_MASK) - before
                    with contextlib.suppress(*UNREADABLE):
                        found[str(kernel.object("_OBJECT_HEADER", offset=where, absolute=True).NameInfo.Name.String)] = where
                    entry = entry.ChainLink
        return found

    @classmethod
    def _name(cls, kernel, body, found: "source.Opened") -> None:
        with contextlib.suppress(*UNREADABLE):
            if found.kind == "file":
                cls._file(kernel, body.cast("_FILE_OBJECT"), found)
            elif found.kind == "key":
                key = body.cast("_CM_KEY_BODY")
                found.tags = int(key.HandleTags)
                found.name = cls._key(key)
            else:
                found.name = cls._path(kernel, int(body.vol.offset))

    @staticmethod
    def _key(key) -> Optional[str]:
        """Full name of a registry key.  It is in capital letters here, Windows answers with those of the hive."""
        name, block = key.get_full_key_name(), key.KeyControlBlock
        while name and int(block.ParentKcb):
            if not int(block.NameBlock.Compressed):  # two bytes for each letter, of which Volatility reads one
                return None
            block = block.ParentKcb
        return None if name is None else f"\\REGISTRY\\{name}".rstrip("\\")

    @classmethod
    def _file(cls, kernel, file, found: "source.Opened") -> None:
        """The name of a file or folder, and whether it is on a disc.  Of what cannot be read nothing is said."""
        device = None
        with contextlib.suppress(*UNREADABLE):
            device = cls._path(kernel, int(file.DeviceObject))
            name = str(file.FileName.String) if int(file.FileName.Length) else ""
            if device and name[:1] in ("", "\\"):  # else it began at another folder
                found.name = device + name
        with contextlib.suppress(*UNREADABLE):
            if str(file.Vpb.DeviceObject.DriverObject.DriverName.String).lower() == READ_ONLY:
                found.disc = device or READ_ONLY
        with contextlib.suppress(*UNREADABLE):
            found.volume = cls._volume(kernel, int(file.DeviceObject), device)

    @staticmethod
    def _path(kernel, body: int) -> Optional[str]:
        """Full name of an object: that of the directory it is in, and so on.  "" if it has none, None if it cannot be read."""
        path, before = "", kernel.get_type("_OBJECT_HEADER").relative_child_offset("Body")
        with contextlib.suppress(*UNREADABLE):
            for _ in range(32):
                header = kernel.object("_OBJECT_HEADER", offset=(body & KERNEL_MASK) - before, absolute=True)
                if not int(header.InfoMask) & NAMED:
                    return path and "\\..." + path  # what Windows says for one in a private directory
                info = header.NameInfo
                name, body = str(info.Name.String).strip("\\"), int(info.Directory)
                path = f"\\{name}{path}" if name else path  # the first directory is only called "\\"
                if not body:
                    return path or "\\"
        return None

    def _own_thread(self, process, teb: int) -> Optional["source.ThreadFacts"]:
        for thread in threads.Threads.list_threads(self.context, self.config["kernel"], process) if teb else ():
            with contextlib.suppress(exceptions.InvalidAddressException):
                if int(thread.Tcb.Teb) == teb:
                    return self._about(thread)
        return None

    @staticmethod
    def _about(thread) -> Optional["source.ThreadFacts"]:
        """What NtQueryInformationThread tells about a thread.

        Checked in the kernel itself: that function and KeQueryBasePriorityThread of builds 19041 and 26100.
        """
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError, IndexError):
            tcb, affinity = thread.Tcb, thread.Tcb.UserAffinity
            if tcb.has_member("UserAffinityPrimaryGroup"):  # Windows 11
                group = int(tcb.UserAffinityPrimaryGroup)
                mask = int(affinity.StaticBitmap[group]) if group < int(affinity.Count) else 0
            else:
                mask = int(affinity.Mask)
            base = int(tcb.Saturation) * 16 or int(tcb.BasePriority) - int(tcb.Process.BasePriority)
            flags = {17: "HideFromDebugger", 24: "ThreadPagePriority", 42: "DisableDynamicCodeOptOut"}
            values = {kind: int(getattr(thread, name)) for kind, name in flags.items() if thread.has_member(name)}
            if int(thread.IrpList.Flink) & KERNEL_MASK == thread.IrpList.vol.offset & KERNEL_MASK:
                values[16] = 0  # no pending I/O.  If there was some, it may be over by now
            status = int(thread.ExitStatus) & 0xFFFFFFFF if int(tcb.Header.SignalState) else None
            pid, tid, teb = int(thread.Cid.UniqueProcess), int(thread.Cid.UniqueThread), int(tcb.Teb)
            return source.ThreadFacts(pid, tid, teb, status, mask, int(tcb.Priority), base, values)
        return None

    def _images(self, process) -> Dict[int, str]:
        if process.vol.offset not in self._image_cache:
            modules = self._modules(self._regions(process))
            self._image_cache[process.vol.offset] = {m.base: m.name for m in modules}
        return self._image_cache[process.vol.offset]

    # --- finding threads and their registers ----------------------------------------------

    @staticmethod
    def _is_suspicious(src, address: int) -> bool:
        """Executable memory that no file on disk accounts for.  See ``_deleted`` for files that are gone."""
        region = src.region_at(address)
        if region is None or src.is_image_backed(address):
            return src.rewritten(address) > 0
        if "EXECUTE" in region.protection:
            return True
        # The VAD keeps the first protection only; the page table has the current one
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
            return source.executable(src._layer._translate_entry(address & ~0xFFF)[0])
        return False

    @staticmethod
    def _remark(src, *addresses: int) -> str:
        """What else is special about the code that made a thread or callback interesting."""
        regions = [region for region in map(src.region_at, addresses) if region and region.deleted]
        if regions:
            return f", code from a deleted file ({regions[0].name})"
        count, address = max((src.rewritten(address), address) for address in addresses)
        pages = f"{count} executable page{'s' * (count > 1)}"
        return f", {src.module_at(address).name} was changed in memory ({pages})" if count else ""

    @staticmethod
    def _follows_call(src, address: int) -> bool:
        code = src.read(address - 7, 7) or b"\0" * 7
        return code[2] == 0xE8 or any(code[-n] == 0xFF and code[1 - n] >> 3 & 7 == 2 for n in (2, 3, 4, 6, 7))

    def _caller(self, src, rsp: int, width: int = 8) -> int:
        """First return address on the user stack that leads to suspicious memory."""
        region = src.region_at(rsp)
        end = min(region.end, rsp + 0x8000) if region else rsp
        for address in range(rsp & -width, end, width):
            data = src.read(address, width)
            value = int.from_bytes(data, "little") if data else 0
            if 0x10000 <= value < USER_LIMIT and self._is_suspicious(src, value) and self._follows_call(src, value):
                return value
        return 0

    @staticmethod
    def _registers32(src, teb: int) -> Optional[Dict[str, int]]:
        """Where the 32-bit code of a WoW64 thread is.  The 64-bit side keeps this in its own memory."""
        slot = src.read(teb + WOW64_CPU_SLOT, 8)
        saved = src.read(struct.unpack("<Q", slot)[0], 0xD0) if slot else None
        if not saved or struct.unpack_from("<H", saved, 2)[0] != 0x14C:
            return None
        return {"rip": struct.unpack_from("<I", saved, 4 + 0xB8)[0], "rsp": struct.unpack_from("<I", saved, 4 + 0xC4)[0]}

    @staticmethod
    def _teb32(src, teb: int) -> int:
        offset = src.read(teb + 0x180C, 4)  # TEB.WowTebOffset
        return teb + (offset and struct.unpack("<i", offset)[0] or 0x2000)

    def _user_registers(self, thread, src) -> Tuple[Optional[Dict[str, int]], str]:
        """User mode registers of a thread, and how complete they are.  Only those of one that ran on a CPU, or in 32-bit code, have "cs"."""
        try:
            regs, quality = self._read_registers(thread, src)
        except exceptions.InvalidAddressException:
            regs, quality = None, "its kernel stack is not in the image"
        return regs, quality + ", suspended" * self._is_suspended(thread)

    @staticmethod
    def _is_suspended(thread) -> bool:
        with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
            return int(thread.Tcb.State) == STATE_WAITING and int(thread.Tcb.WaitReason) == WAIT_SUSPENDED
        return False

    def _has_crashed(self, thread) -> bool:
        """Whether the program did not handle an exception of this thread, and Windows is about to end the process.

        Once all handlers have refused, ntdll calls NtRaiseException.  The kernel marks the process, reports the error,
        waits for an answer, and then ends the process; all of that happens within the call.  Checked in the kernel:
        KiDispatchException, DbgkForwardException and DbgkpSendErrorMessage of build 26100.
        """
        kernel = self.context.modules[self.config["kernel"]]
        with contextlib.suppress(exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError):
            if int(thread.Tcb.State) != STATE_RUNNING and int(thread.owning_process().Crashed):
                table = kernel.get_absolute_symbol_address("KiServiceTable")
                place = table + 4 * (int(thread.Tcb.SystemCallNumber) & engine.NUMBER)
                service = table + (int(kernel.object("long", offset=place, absolute=True)) >> 4)
                return service == kernel.get_absolute_symbol_address("NtRaiseException")
        return False

    def _crash(self, thread, src) -> Optional[Tuple[int, str]]:
        """Where the exception was and what is known about it, if the thread has crashed."""
        if not self._has_crashed(thread):
            return None
        regs = self._registers32(src, int(thread.Tcb.Teb)) if src.wow64 else self._user_registers(thread, src)[0]
        record = src.read(int(thread.Tcb.FirstArgument), 48)
        if record:
            code, address, count, access, data = struct.unpack("<I12xQI4x2Q", record)
            if regs and not regs["rip"]:
                address = 0  # wow64.dll replaces this one with an address of its own
            detail = f"exception {code:#x}"
            if code in (0xC0000005, 0xC0000006) and count > 1:  # access violation, or the page could not be read from the disk
                detail += f" {({0: 'reading', 1: 'writing', 8: 'executing'}).get(access, 'accessing')} {data:#x}"
            return address, detail
        if not regs:
            raise CannotRun("it has crashed, and where that was is not in the image")
        return regs["rip"], "the record of the exception is not in the image"

    def _trap_frame(self, thread):
        """Where the kernel keeps the registers that the thread had in user mode, None if they are not there.

        A suspended thread waits once more, on top of whatever it was doing.  Meanwhile ``TrapFrame`` is empty or
        belongs to the kernel, but the frame of the user stays at the bottom of the kernel stack, where Windows
        itself looks for it.  Checked in the kernel: PspGetBaseTrapFrame and KiDeliverApc of builds 19041 and 26100.
        A thread that has crashed may have done so by a jump to any address, 0 for example.
        """
        kernel, crashed = self.context.modules[self.config["kernel"]], self._has_crashed(thread)
        of_user = lambda frame: int(frame.SegCs) & 3 == 3 and (crashed or 0x10000 <= int(frame.Rip) < USER_LIMIT)  # noqa: E731
        if int(thread.Tcb.TrapFrame) and of_user(thread.Tcb.TrapFrame):
            return thread.Tcb.TrapFrame.dereference()
        if crashed or self._is_suspended(thread):
            with contextlib.suppress(exceptions.SymbolError, AttributeError):
                stack = int(thread.Tcb.InitialStack)
                for _ in range(8):
                    frame = kernel.object("_KTRAP_FRAME", stack - kernel.get_type("_KTRAP_FRAME").size, absolute=True)
                    control = kernel.object("_KSTACK_CONTROL", stack, absolute=True)
                    if not int(control.StackExpansion):
                        return frame if of_user(frame) else None
                    stack = int(control.Previous.InitialStack)  # the kernel went on with a larger stack
        return None

    def _kernel_modules(self) -> List[Tuple[int, ...]]:
        """(base, size, .pdata, its size) of every loaded kernel module, the kernel itself included."""
        if self._loaded is None:
            kernel = self.context.modules[self.config["kernel"]]
            self._loaded = [(kernel.offset, pe.image_size(self.context.layers[kernel.layer_name].read, kernel.offset))]
            with contextlib.suppress(exceptions.InvalidAddressException):
                head = kernel.get_absolute_symbol_address("PsLoadedModuleList")
                kind = "_KLDR_DATA_TABLE_ENTRY" if kernel.has_type("_KLDR_DATA_TABLE_ENTRY") else "_LDR_DATA_TABLE_ENTRY"
                link = kernel.get_type(kind).relative_child_offset("InLoadOrderLinks")
                first = kernel.object(kind, offset=head - link, absolute=True)
                for module in first.InLoadOrderLinks:
                    if int(module.DllBase) != kernel.offset:
                        known = kind[1] == "K"  # the header with this information may be paged out
                        table, size = (int(module.ExceptionTable), int(module.ExceptionTableSize)) if known else (0, 0)
                        self._loaded.append((int(module.DllBase), int(module.SizeOfImage), unwind.canonical(table), size))
        return self._loaded

    def _read_registers(self, thread, src, cpu=None) -> Tuple[Optional[Dict[str, int]], str]:
        """``cpu``: the one that works on a system call of this thread, if there is one."""
        kernel = self.context.modules[self.config["kernel"]]
        if cpu is None and int(thread.Tcb.State) in (STATE_RUNNING, STATE_TERMINATED):
            return self._registers_on_cpu(thread, src)
        frame = self._trap_frame(thread)
        if frame is None:
            return None, "it has no user mode trap frame"
        regs = {name: int(getattr(frame, name.capitalize())) for name in ("rip", "rsp", "rbp", "rbx", "rsi", "rdi")}
        regs["eflags"] = int(frame.EFlags) & 0xCD5 | 0x202
        regs["mxcsr"] = 0x1F80
        low = int(frame.SegCs) & 0xFFFF == engine.CODE32  # that never makes a system call itself
        called = not low and src.read(regs["rip"] - 2, 2) in (b"\x0f\x05", b"\xcd\x2e")
        # Suspended in the middle of kernel code, for example for a missing page, or before it ran for the first time
        interrupted = int(thread.Tcb.TrapFrame) not in (0, int(frame.vol.offset))
        if interrupted and not called and src.wow64:  # in 32-bit code, or the 64-bit side did not prepare that yet
            return None, "the state of its 32-bit code is not known"
        if low and not src.wow64:
            return None, "it is in 32-bit code of a 64-bit program"
        if low:
            regs["cs"] = engine.CODE32
        if called:
            # The wait succeeds.  The kernel remembers the first argument, in case it must be repeated.
            regs.update(rax=0, rcx=regs["rip"], r11=regs["eflags"], r10=int(thread.Tcb.FirstArgument))
        else:  # interrupted at an arbitrary instruction: volatile registers count as well
            regs.update({n: int(getattr(frame, n.capitalize())) for n in ("rax", "rcx", "rdx", "r8", "r9", "r10", "r11")})
            for index in range(6):
                xmm = getattr(frame, f"Xmm{index}")
                regs[f"ymm{index}"] = int(xmm.Low) & (1 << 64) - 1 | (int(xmm.High) & (1 << 64) - 1) << 64

        saved = None
        # The kernel stack of a thread that waits, for whatever or only for a CPU, has the rest.  Checked in the kernel:
        # SwapContext of builds 19041 and 26100 clears Running after the last of it was saved
        if cpu or not int(getattr(thread.Tcb, "Running", 0)) and not interrupted:
            # win32k is only mapped in processes that use it, so read through the process
            read = lambda address, length: VolatilitySource._read_quietly(src._layer, address & KERNEL_MASK, length)  # noqa: E731
            with contextlib.suppress(exceptions.SymbolError, exceptions.InvalidAddressException):
                saved = unwind.recover_user_registers(
                    read, self._kernel_modules(), int(thread.Tcb.KernelStack), int(frame.vol.offset),
                    kernel.get_absolute_symbol_address("KiSystemServiceCopyEnd"), int(thread.vol.offset), cpu and cpu.regs,
                    None if called or cpu else (regs["rip"], regs["rsp"]),
                )  # fmt: skip
        if saved:
            regs.update({name.replace("xmm", "ymm"): value for name, value in saved.items()})
            return regs, RECOVERED + ", except the upper halves of ymm0-ymm15" * ("rbx" in saved)
        # The trap frame has the others only if it is one of a system call.  An interrupt leaves something else there
        lost = [] if called else ["rbx", "rsi", "rdi"]
        regs.update({name: engine.poison(unwind.GPR.index(name)) for name in [*lost, "r12", "r13", "r14", "r15"]})
        return regs, ", ".join([*lost, "r12-r15"]) + " unknown"

    def _registers_on_cpu(self, thread, src) -> Tuple[Optional[Dict[str, int]], str]:
        """Some images have the registers of the CPUs.  They count if one CPU, and no other, ran this thread."""
        if self._cpus is None:
            self._cpus = []
            if isinstance(src._physical, elf.Elf64Layer):
                file = self.context.layers[src._physical.config["base_layer"]]
                self._cpus = source.processors(lambda address, length: VolatilitySource._read_quietly(file, address, length))
        teb, process = int(thread.Tcb.Teb), thread.owning_process().Pcb
        tables = {src._layer.config["page_map_offset"] & source.FRAME_MASK}
        if process.has_member("UserDirectoryTableBase"):  # on some CPUs user mode has page tables of its own
            tables.add(int(process.UserDirectoryTableBase) & source.FRAME_MASK)
        ends = {engine.CODE64: USER_LIMIT, engine.CODE32: engine.LOW if src.wow64 else 0}
        found = [
            cpu for cpu in self._cpus
            if teb and cpu.regs["gs_base"] == teb and cpu.cr3 & source.FRAME_MASK in tables - {0}
            and 0x10000 <= cpu.regs["rip"] < ends.get(cpu.code, 0)
        ]  # fmt: skip
        if len(found) == 1:
            return {**found[0].regs, "cs": found[0].code}, f"running on CPU {found[0].number}, all registers from its VBCPU note"
        # In the kernel, a CPU has other registers, but unwinding from there leads to those of the program.  Without a
        # complete way back, nobody can tell whether the trap frame is that of an earlier system call
        stack = range(int(thread.Tcb.StackLimit) & KERNEL_MASK, int(thread.Tcb.StackBase) & KERNEL_MASK)
        found = [cpu for cpu in self._cpus if cpu.code == KERNEL_CODE and cpu.regs["rsp"] & KERNEL_MASK in stack]
        if len(found) == 1:
            regs, quality = self._read_registers(thread, src, found[0])
            if quality == RECOVERED:
                return regs, f"in a system call on CPU {found[0].number}, {quality}"
        return None, "its registers were on a CPU"

    def _resumed(self, thread, src, regs: Dict[str, int]) -> "engine.State":
        """The thread where it was, with what ``_user_registers`` found."""
        code = regs.pop("cs", 0)
        regs["gs_base"] = int(thread.Tcb.Teb)
        if src.wow64:
            regs["fs_base"] = self._teb32(src, regs["gs_base"])
        state = engine.State(regs, low=code == engine.CODE32, number=None if code else int(thread.Tcb.SystemCallNumber))
        engine.kernel.process.queued_before(state.world, self._queued(thread, src))
        state.world.requests = self._requests(thread, src)
        return state

    def _queued(self, thread, src) -> List["engine.kernel.process.Queued"]:
        """The functions that are to run in the thread at its next chance (user APCs), in that order.

        The flags next to the queue do not count: they are only set once such a chance has come.  Checked in the
        kernel: KeTestAlertThread, KiInsertQueueApc and KiStackAttachProcess of builds 19041 and 26100.
        """
        kernel, found = self.context.modules[self.config["kernel"]], []
        with contextlib.suppress(exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError, IndexError):
            # The queue is put aside while the thread works in the memory of another process
            state = thread.Tcb.SavedApcState if int(thread.Tcb.ApcStateIndex) else thread.Tcb.ApcState
            place = kernel.get_type("_KAPC").relative_child_offset
            before = head = state.ApcListHead[USER_MODE].vol.offset & KERNEL_MASK
            here = int(state.ApcListHead[USER_MODE].Flink) & KERNEL_MASK
            while here != head:
                if len(found) == MAX_QUEUED:
                    return [*found, "more"]
                apc = kernel.object("_KAPC", offset=here - place("ApcListEntry"), absolute=True)
                whose, back = int(apc.Thread) & KERNEL_MASK, int(apc.ApcListEntry.Blink) & KERNEL_MASK
                if (whose, back) != (thread.vol.offset & KERNEL_MASK, before) or not int(apc.Inserted) or int(apc.ApcMode) != USER_MODE:
                    break
                where = [apc.vol.offset + place(name) for name in ("NormalRoutine", "NormalContext", "SystemArgument1", "SystemArgument2")]
                routine, *values = (int(kernel.object("unsigned long long", offset=at, absolute=True)) for at in where)
                if src.wow64 and (1 << 64) - routine >> 2 < engine.LOW:  # how a 32-bit function is told from others
                    routine = (1 << 64) - routine >> 2
                found.append((routine, *values))
                before, here = here, int(apc.ApcListEntry.Flink) & KERNEL_MASK
            else:
                return found
        return [*found, "something that cannot be read"]

    def _requests(self, thread, src) -> List["source.Request"]:
        """The requests to drivers whose end is what the thread waits for.  Another thread can have made them."""
        kernel, tcb = self.context.modules[self.config["kernel"]], thread.Tcb
        with contextlib.suppress(exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError):
            if int(tcb.State) == STATE_WAITING:
                start, size = int(tcb.WaitBlockList) & KERNEL_MASK, kernel.get_type("_KWAIT_BLOCK").size
                count = min(int(tcb.WaitBlockCount), MAX_WAIT)
                blocks = [kernel.object("_KWAIT_BLOCK", offset=start + size * index, absolute=True) for index in range(count)]
                every = bool(blocks) and int(blocks[0].WaitType) == 0
                objects = [int(block.Object) & KERNEL_MASK for block in blocks]
                if src.requests is None:
                    src.requests = list(self._pending(thread.owning_process()))
                return [
                    dataclasses.replace(request, index=0 if every else index)
                    for index, waited in enumerate(objects) for signaled, request in src.requests if waited == signaled
                ]  # fmt: skip
        return []

    def _pending(self, process) -> Iterator[Tuple[int, "source.Request"]]:
        """(object that its end signals, request) for each request that a thread of the process made.

        Those for files that have an I/O completion port are missing: Windows keeps them elsewhere, and what waits
        for them mostly waits for the port.  Checked in the kernel itself: IopQueueIrpToFileObject of build 26100.
        """
        kernel = self.context.modules[self.config["kernel"]]
        place = kernel.get_type("_IRP").relative_child_offset("ThreadListEntry")
        for thread in threads.Threads.list_threads(self.context, self.config["kernel"], process):
            with contextlib.suppress(exceptions.InvalidAddressException):
                head, here = thread.IrpList.vol.offset & KERNEL_MASK, int(thread.IrpList.Flink) & KERNEL_MASK
                for _ in range(MAX_REQUESTS):
                    irp = kernel.object("_IRP", offset=here - place, absolute=True)
                    if here == head or int(irp.Type) != IRP:
                        break
                    here = int(irp.ThreadListEntry.Flink) & KERNEL_MASK
                    with contextlib.suppress(exceptions.InvalidAddressException):
                        yield from self._ends(irp)

    @staticmethod
    def _ends(irp) -> Iterator[Tuple[int, "source.Request"]]:
        """The request, once for each object that its end signals.

        Checked in the kernel itself: IopCompleteRequest of builds 19041 and 26100.
        """
        overlay = irp.Tail.Overlay
        place, file = overlay.CurrentStackLocation, overlay.OriginalFileObject.dereference().cast("_FILE_OBJECT")
        event, waits, control = int(irp.UserEvent) & KERNEL_MASK, int(file.Flags) & SYNCHRONOUS_IO, place.Parameters.DeviceIoControl
        driver = ""
        with contextlib.suppress(exceptions.InvalidAddressException):
            driver = str(file.DeviceObject.DriverObject.DriverName.String)
        buffer, room = int(irp.UserBuffer), int(control.OutputBufferLength)
        with contextlib.suppress(exceptions.InvalidAddressException):
            if int(irp.MdlAddress):  # the driver writes to the memory of the program itself
                buffer, room = int(irp.MdlAddress.StartVa) + int(irp.MdlAddress.ByteOffset), int(irp.MdlAddress.ByteCount)
        request = source.Request(
            0, driver, int(place.MajorFunction), int(place.MinorFunction), int(control.IoControlCode), int(irp.UserIosb),
            bool(int(irp.AllocationFlags) & SHORT_STATUS), buffer, room,
        )  # fmt: skip
        if event:
            yield event, request
        if waits or not event:
            yield file.Event.vol.offset & KERNEL_MASK, request

    def _start_state(self, thread, src, entry: int) -> "engine.State":
        """Run ``entry`` as a new thread that borrows this thread's TEB and stack, or raise CannotRun."""
        teb = int(thread.Tcb.Teb)
        low = src.wow64 and entry < engine.LOW
        regs = {"rcx": 0, "eflags": 0x202, "gs_base": teb, "mxcsr": 0x1F80}
        pages: Dict[int, bytes] = {}
        if src.wow64:
            regs["fs_base"] = self._teb32(src, teb)
        if low:
            ready = self._ready_for_low(thread, src)
            regs.update({name: ready.regs[name] for name in ("r12", "r13", "r14", "r15")})
            pages = ready.pages
        data = src.read(regs["fs_base"] + 4, 8) if low else src.read(teb + 8, 16)
        base, limit = struct.unpack("<II" if low else "<QQ", data) if data else (0, 0)
        rsp = (base - 0x1000 & ~0xF) - 0x808 if base > limit else 0
        regs.update(rip=entry, rsp=rsp)
        page = rsp & ~0xFFF
        content = bytearray(pages.get(page) or src.page(page)[0] or bytes(source.PAGE))
        if low:
            struct.pack_into("<II", content, rsp & 0xFFF, engine.SENTINEL32, 0)  # return address, argument
        else:
            struct.pack_into("<Q", content, rsp & 0xFFF, engine.SENTINEL)
        pages[page] = bytes(content)
        return engine.State(regs, pages, last_unbacked=entry, low=low)

    def _ready_for_low(self, thread, src) -> "engine.State":
        """State of a WoW64 thread at the moment its 32-bit code would continue."""
        regs, quality = self._user_registers(thread, src)
        if not regs:
            raise CannotRun(f"{quality}, and 32-bit code cannot be started without the registers")
        run = engine.Engine(self._shared(src), self._resumed(thread, src, regs), engine.Limits(blocks=200_000, seconds=5), explore=False)
        ready, state = run.run_to_low(), run.snapshot()
        run.release()
        if not ready:
            raise CannotRun(f"it does not get back to its 32-bit code: {run.stop}")
        return state

    def _report(self, src, tid: int, reason: object) -> None:
        """A thread cannot be run.  Says why if the analyst asked for it or for its process, else it is only counted."""
        self._told = True
        if self.config.get("tid") is None and not self.config.get("pid"):
            self._unable += 1
        else:
            vollog.warning(f"Thread {tid} of process {src.pid} cannot be run: {reason}")

    def _shared(self, src) -> "engine.Process":
        """What all traces of a process have in common; costly, so only made when needed."""
        if src.process is None:
            src.process = engine.Process(src, self._reply)
        return src.process

    def _find(self, process, src) -> Iterator[Tuple[int, Optional["engine.State"], "engine.Event"]]:
        """(tid, state, first event) for every thread worth tracing.  One that has crashed does nothing more, so it has no state."""
        kernel_name, entry, wanted = self.config["kernel"], self.config.get("entry"), self.config.get("tid")
        for thread in threads.Threads.list_threads(self.context, kernel_name, process):
            tid = 0
            try:
                tid = int(thread.Cid.UniqueThread)
                if wanted not in (None, tid):
                    continue
                self._met = True
                ended = int(thread.Tcb.State) == STATE_TERMINATED
                if ended or int(getattr(thread.Tcb, "SystemThread", 0)):
                    if wanted is not None:
                        raise CannotRun("it has ended" if ended else "it only runs in the kernel")
                    continue
                if entry:
                    state = self._start_state(thread, src, entry)
                    yield tid, state, engine.Event("start", "start", target=src.describe(entry), detail="requested address")
                    return
                begin = int(thread.Win32StartAddress)
                regs, quality = self._user_registers(thread, src)
                crash = self._crash(thread, src)
                caller = crash[0] if crash and self._is_suspicious(src, crash[0]) else 0
                if regs or crash:
                    low = bool(regs) and regs.get("cs") == engine.CODE32
                    places = [(regs, 4 if low else 8)] if regs else []
                    if src.wow64 and not low:
                        regs32 = self._registers32(src, int(thread.Tcb.Teb))
                        places += [(regs32, 4)] if regs32 else []
                    for place, width in places:
                        # What a CPU runs is code, whatever is known about the memory
                        inside = self._is_suspicious(src, place["rip"]) or "cs" in place and not src.is_image_backed(place["rip"])
                        caller = caller or (place["rip"] if inside else self._caller(src, place["rsp"], width))
                if not caller and not self._is_suspicious(src, begin):
                    if wanted is None and not (crash and self.config.get("pid")):
                        self._ordinary += 1
                        continue
                remark = self._remark(src, caller, begin)
                if (regs or crash) and not self.config["fresh"]:
                    address, quality = crash or (regs["rip"], quality)
                    detail = f"called from {caller:#x}, {quality}" if caller else quality
                    detail += remark
                    compiler = next((m.name for m in src.modules if m.name in COMPILERS), "") if caller and not remark else ""
                    detail += f", {compiler} creates code at run time" if compiler else ""
                    state = None if crash else self._resumed(thread, src, regs)
                    yield tid, state, engine.Event("start", "crashed" if crash else "resume", target=src.describe(address), detail=detail)
                else:
                    detail = "start address, unknown argument" + ("" if regs else f"; {quality}") + remark
                    state = self._start_state(thread, src, begin)
                    yield tid, state, engine.Event("start", "start", target=src.describe(begin), detail=detail)
            except CannotRun as reason:
                self._report(src, tid, reason)
            except exceptions.InvalidAddressException as error:
                vollog.debug(f"Thread {thread.vol.offset:#x} skipped: {error}")
                if wanted in (None, tid):
                    self._report(src, tid, "what the kernel knows about it is not in the image")
        if entry:
            vollog.warning(f"Process {src.pid} has no thread that the code at {entry:#x} could borrow")

    # --- finding code that only the thread pool knows about -------------------------------

    def _layout(self, src, low: bool = False) -> Optional["threadpool.Layout"]:
        """Thread pool structures of this process, from the symbols of its (32-bit) ntdll."""
        ntdll = next((m for m in src.modules if m.name == "ntdll.dll" and (src.wow64 and m.base < engine.LOW) == low), None)
        if ntdll is None:
            return None
        if ntdll.base not in self._layouts:
            self._layouts[ntdll.base] = None  # do not try again for every process
            guid = pe.pdb_guid(src.read, ntdll.base) or self._guid_elsewhere(ntdll.base)
            reason = "there are no symbols for ntdll"
            try:
                # The name was read from the image, and it becomes part of a path and of a URL
                name = guid and guid[2].lower() in ("ntdll.pdb", "wntdll.pdb") and pdbutil.PDBUtility.load_windows_symbol_table(
                    self.context, *guid, "volatility3.framework.symbols.intermed.IntermediateSymbolTable",
                    interfaces.configuration.path_join(self.config_path, "ntdll32" if low else "ntdll"), self._progress_callback,
                )  # fmt: skip
                if name:
                    reason = "the symbols of this ntdll do not describe its thread pool"  # true of Windows 8.1
                    self._layouts[ntdll.base] = self._read_layout(name, ntdll.base, 4 if low else 8)
            # OSError: no network, or the folder for symbols is read-only.  HTTPException: a proxy that talks nonsense
            except (exceptions.VolatilityException, OSError, HTTPException, ValueError, KeyError) as error:
                vollog.debug(f"Symbols for ntdll: {error}")
            if self._layouts[ntdll.base] is None:
                which = "of 32-bit programs " if low else ""
                vollog.warning(f"Thread pool callbacks {which}are not searched, {reason}")
        return self._layouts[ntdll.base]

    def _guid_elsewhere(self, base: int) -> Optional[Tuple[str, int, str]]:
        """The page that names the symbol file may only be left in some other process."""
        for process in self._processes:
            with contextlib.suppress(exceptions.InvalidAddressException, AttributeError):
                layer = self.context.layers[process.add_process_layer()]
                guid = pe.pdb_guid(lambda address, length: VolatilitySource._read_quietly(layer, address, length), base)
                if guid:
                    return guid
        return None

    def _read_layout(self, table: str, base: int, width: int) -> "threadpool.Layout":
        space = self.context.symbol_space
        address = lambda name: base + space.get_symbol(f"{table}{BANG}{name}").address  # noqa: E731
        offsets = lambda name, fields: {f: space.get_type(f"{table}{BANG}{name}").relative_child_offset(f) for f in fields}  # noqa: E731
        starts = {}
        for kind, (structure, _) in threadpool.KINDS.items():
            starts[kind] = offsets(structure, ["CleanupGroupMember"])["CleanupGroupMember"] if kind in ("io", "alpc") else 0
        return threadpool.Layout(
            {address(symbol): kind for kind, (_, symbol) in threadpool.KINDS.items()},
            offsets("_TPP_CLEANUP_GROUP_MEMBER", threadpool.MEMBER), starts,
            offsets("_TP_TIMER", ("Inserted", "DueTime", "Period")),
            {address(name): fired for name, fired in threadpool.WRAPPERS.items() if space.has_symbol(f"{table}{BANG}{name}")},
            width,
        )  # fmt: skip

    @staticmethod
    def _private_memory(src, limit: int = USER_LIMIT) -> Iterator[Tuple[int, bytes]]:
        for region in src.regions:
            if region.start < limit and region.private and "WRITE" in region.protection:
                for address, length, _, _, _ in src._layer.mapping(region.start, region.end - region.start, ignore_errors=True):
                    data = VolatilitySource._read_quietly(src._layer, address, length)
                    if data:
                        yield address, data

    def _find_registered(self, process, src) -> Iterator[Tuple[int, "engine.State", "engine.Event"]]:
        """The same as ``_find``, for callbacks whose turn has not come yet."""
        if self.config.get("tid") is not None or self.config.get("entry"):
            return
        found_all = []
        for low in (False, True) if src.wow64 else (False,):
            layout = self._layout(src, low)
            if layout:
                memory = self._private_memory(src, engine.LOW if low else USER_LIMIT)
                found_all += threadpool.find(memory, src.read, layout)
        chosen = []
        for found in found_all:
            reason = self._why_suspicious(src, found.callback)
            if reason is not None:
                chosen.append((not found.armed, found.due, found, reason))
        if not chosen:
            return
        # Timers fire one after the other, and a later one may need what an earlier one did
        carried = None
        for idle, _, found, reason in sorted(chosen, key=lambda item: item[:2]):
            detail = self._schedule(src, found) + reason
            state = self._callback_state(process, src, found, None if idle else carried)
            if state is None:
                vollog.warning(f"Process {src.pid}: no thread to run the callback {found.callback:#x} on")
                continue
            if carried and not idle:
                detail += ", runs after the callback above"
            yield 0, state, engine.Event("start", f"{found.kind} callback", target=self._function(src, found.callback), detail=detail)
            carried = self._finished if not idle else carried

    def _function(self, src, address: int) -> str:
        module = src.module_at(address)
        name = self._exported(src, module).get(address) if module else ""
        return f"{module.name}!{name}" if name else src.describe(address)

    def _exported(self, src, module) -> Dict[int, str]:
        key = module.base, module.name
        if key not in self._exports:
            self._exports[key] = {address: name for name, address in sorted(pe.exports(src.read, module.base).items(), reverse=True)}
        return self._exports[key]

    def _why_suspicious(self, src, callback: int) -> Optional[str]:
        """Remark for the output, None for an ordinary callback.

        Programs register functions of their own, which are not exported.  A timer that goes
        straight to a system function such as NtContinue does the work of hidden code.
        """
        if self._is_suspicious(src, callback):
            return self._remark(src, callback)
        module = src.module_at(callback)
        if module:
            return ", calls a system function directly" if callback in self._exported(src, module) else None
        region = src.region_at(callback)
        return ", points to memory that is not executable now" if region and region.private else None

    def _waiting_threads(self, process):
        """Threads whose stack and TEB other code can borrow."""
        for thread in threads.Threads.list_threads(self.context, self.config["kernel"], process):
            with contextlib.suppress(exceptions.InvalidAddressException):
                if int(thread.Tcb.State) == STATE_WAITING and int(thread.Tcb.Teb):
                    yield thread

    def _callback_state(self, process, src, found, previous=None) -> Optional["engine.State"]:
        for thread in self._waiting_threads(process):
            with contextlib.suppress(CannotRun):
                state = self._start_state(thread, src, found.callback)
                break
        else:
            return None
        if previous:
            state.pages = {**previous.pages, **state.pages}
            state.world = previous.world.clone()
        instance = state.regs["rsp"] + 0x400  # opaque to the callback, zeroed below
        page, offset = instance & ~0xFFF, instance & 0xFFF
        content = bytearray(state.pages.get(page) or src.page(page)[0] or bytes(source.PAGE))
        content[offset : offset + 0x100] = bytes(0x100)
        arguments = [instance if value is None else value for value in found.arguments]
        if state.low:  # they follow the return address on the stack
            struct.pack_into(f"<{len(arguments)}I", content, (state.regs["rsp"] & 0xFFF) + 4, *arguments)
        else:
            state.regs.update(zip(("rcx", "rdx", "r8", "r9"), arguments))
        state.pages[page] = bytes(content)
        return state

    @staticmethod
    def _schedule(src, found) -> str:
        text = "registered in the thread pool, has no thread"
        if found.armed is False:
            return text + ", not set"
        if found.armed:
            data = src.read(engine.SHARED_DATA + 8, 8)
            wait = found.due - (struct.unpack("<Q", data)[0] if data else found.due)
            text += f", due in {max(wait, 0) // 10_000_000} s"
            if found.period:
                text += f", every {found.period} ms"
        return text

    # --- output -------------------------------------------------------------------------

    def _save(self, pid: int, tid: int, label: str, number: int, artifact) -> str:
        if not self.config["dump"]:
            return "Disabled"
        name = f"pid.{pid}.tid.{tid}.{label}.{number}.{artifact.kind}.dmp"
        with self.open(name) as handle:
            handle.write(artifact.data)
        return handle.preferred_filename  # closing the file adds a number when the name is taken

    def _merge(self, trace, shown) -> Iterator[Tuple[int, "engine.Event", int]]:
        """(step, event, occurrences), listing repeated events only once."""
        key = lambda e: (*e.key(), e.result)  # noqa: E731
        merge = not self.config["all-events"]
        counts = collections.Counter(map(key, trace.events))
        wanted, done = {id(e) for e in shown}, set()
        for step, event in enumerate(trace.events, 1):
            if id(event) in wanted and not (merge and key(event) in done):
                done.add(key(event))
                yield step, event, counts[key(event)] if merge else 1

    def _rows(self, pid: int, name: str, tid: int, first, traces) -> Iterator[Tuple[int, Tuple]]:
        def row(level, trace, step, kind, call="-", origin="-", caller="-", target="-", detail="-", result="-", basis="-"):
            values = [str(v) or "-" for v in (kind, call, origin, caller, target, detail, result, basis)]
            return level, (pid, name, tid, trace.label, step, *values)

        saved = set()
        for trace in traces:
            if trace.question is None:
                yield row(0, trace, 0, "start", first.name, target=first.target, detail=first.detail)
                shown = trace.events
            else:
                question = trace.question
                parent = trace.label.rpartition(".")[0] or "base"
                shown = trace.events if self.config["all-events"] else trace.new + trace.events[-1:]
                count = len(trace.new) - 1
                result = f"{count} new" if count > 0 else "nothing new"
                yield row(0, trace, 0, "what-if", question.name, caller=question.caller, target=question.target,
                          detail=f"{question.choice} (asked by trace {parent})", result=result, basis="forced")  # fmt: skip
                if count <= 0 and not self.config["all-events"]:
                    continue
            for step, event, count in self._merge(trace, shown):
                detail = f"{event.detail} ({count} times)".strip() if count > 1 else event.detail
                if event.kind == "stop" and event.name == "instruction budget used up":
                    detail = f"more than --budget {self.config['budget']} lets it go on"
                yield row(1, trace, step, event.kind, event.name, event.origin, event.caller,
                          event.target, detail, event.result, event.basis)  # fmt: skip
            for number, artifact in enumerate(trace.artifacts, 1):
                if (artifact.kind, artifact.data) in saved:
                    continue
                saved.add((artifact.kind, artifact.data))
                preview = "".join(chr(b) if 32 <= b < 127 else "." for b in artifact.data[:48])
                yield row(1, trace, len(trace.events), "artifact", artifact.kind, target=artifact.target,
                          detail=f"{len(artifact.data)} bytes: {preview}",
                          result=self._save(pid, tid, trace.label, number, artifact))  # fmt: skip

    def _generator(self) -> Iterator[Tuple[int, Tuple]]:
        if MISSING:
            vollog.error(f"Thaw needs extra packages, run: pip install unicorn capstone ({MISSING})")
            return
        kernel = self.context.modules[self.config["kernel"]]
        if not symbols.symbol_table_is_64bit(context=self.context, symbol_table_name=kernel.symbol_table_name):
            vollog.error("Thaw supports 64-bit Windows only")
            return
        if self.config.get("entry") and len(self.config.get("pid") or []) != 1:
            vollog.error("--entry needs exactly one --pid")
            return
        self._reply = None
        if self.config.get("reply"):
            try:
                with resources.ResourceAccessor().open(self.config["reply"]) as handle:
                    self._reply = handle.read()
            except (OSError, exceptions.OfflineException) as error:
                vollog.error(f"The --reply file cannot be read: {error}")
                return
        self._image_cache: Dict[int, Dict[int, str]] = {}
        self._exports: Dict[Tuple[int, str], Dict[int, str]] = {}
        self._finished: Optional["engine.State"] = None
        self._loaded: Optional[List[Tuple[int, ...]]] = None
        self._layouts: Dict[int, Optional["threadpool.Layout"]] = {}
        processes = self._processes = list(pslist.PsList.list_processes(self.context, self.config["kernel"]))
        excluded = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        limits = engine.Limits(blocks=self.config["budget"])
        for index, process in enumerate(processes):
            if excluded(process):
                continue
            pid = process.UniqueProcessId
            self._progress_callback and self._progress_callback(100 * index / len(processes), f"Thaw: process {pid}")
            try:
                src = self._load(process, processes)
            except (exceptions.InvalidAddressException, AttributeError) as error:
                vollog.log(logging.WARNING if self.config.get("pid") else logging.DEBUG, f"Process {pid} skipped: {error}")
                continue
            if self.config.get("symbols-only"):
                for low in (False, True):
                    self._layout(src, low)
                continue
            name = utility.array_to_string(process.ImageFileName, errors="replace")
            found, self._ordinary, self._told = False, 0, False
            for tid, state, first in itertools.chain(self._find(process, src), self._find_registered(process, src)):
                found = True
                if state is None:
                    yield from self._rows(int(pid), name, tid, first, [explore.Trace("base", [engine.Event("stop", UNHANDLED)], UNHANDLED)])
                    continue
                shared = self._shared(src)
                for note in shared.table.notes:
                    vollog.warning(f"Process {pid}: {note}")
                if shared.table.inferred:
                    vollog.info(f"Process {pid}: number inferred for {', '.join(sorted(shared.table.inferred))}")
                call = shared.waiting_in(state)
                if call == "NtWaitForSingleObject":
                    engine.kernel.process.waited_for(state.world, src, state.regs.get("r10", 0))
                if call:
                    first.detail = f"waiting in {call}, {first.detail}"
                    if state.last_unbacked:  # the caller is certain, and not the first address on the stack that could be one
                        first.detail = re.sub("called from [^,]+", f"called from {state.last_unbacked:#x}", first.detail)
                traces = explore.explore(shared, state, self.config["branches"], self.config["depth"], limits)
                self._finished = traces[0].final
                zeroed = max(t.assumed_zero for t in traces)
                vollog.info(f"Thread {tid}: {zeroed} never-touched pages read as zero, {src.borrowed} pages from other processes")
                yield from self._rows(int(pid), name, tid, first, traces)
            if self._ordinary and not found and self.config.get("pid"):
                vollog.warning(f"Process {pid}: {self._ordinary} thread(s) run code from files on the disk, as far as is known, "
                               "and are not traced.  To trace one of them, use --tid")  # fmt: skip
            elif self.config.get("pid") and not (found or self._told or self.config.get("entry")) and self.config.get("tid") is None:
                vollog.warning(f"Process {pid} has no thread to trace: they have ended, or only run in the kernel")
        for pid in sorted({*(self.config.get("pid") or ())} - {int(process.UniqueProcessId) for process in processes}):
            vollog.warning(f"There is no process {pid} in the image")
        if self.config.get("tid") is not None and not self._met:
            vollog.warning(f"There is no thread {self.config['tid']} in the processes that were looked at")
        if self._unable:
            vollog.warning(f"{self._unable} thread(s) cannot be run.  With --pid or --tid, the reason is shown")

    def run(self) -> renderers.TreeGrid:
        return renderers.TreeGrid(
            [
                ("PID", int), ("Process", str), ("TID", int), ("Trace", str), ("Step", int), ("Type", str),
                ("Call", str), ("Origin", str), ("Caller", str), ("Target", str), ("Detail", str),
                ("Result", str), ("Basis", str),
            ],
            self._generator(),
        )  # fmt: skip
