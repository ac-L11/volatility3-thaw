# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Resume frozen code in Unicorn, with memory loaded on demand from the image."""

import bisect
import copy
import hashlib
import re
import struct
import time
import zlib
from collections import Counter
from dataclasses import dataclass, field, replace
from typing import Dict, List, Optional, Sequence, Tuple

import unicorn
from unicorn import x86_const as ux

from . import avx, kernel, lookup, pe, retrace, stdcall, syscalls
from .source import ABSENT, MASK64, MEM_IMAGE, MEM_MAPPED, MEM_PAGE_FILE, MEM_PRIVATE, PAGE, ZERO, Module, Region, Source

ZERO_PAGE = bytes(PAGE)
SHARED_DATA = 0x7FFE0000  # KUSER_SHARED_DATA
MAX_INSTRUCTION = 15
SENTINEL = 0x7FFF_FFF0_DEAD  # return address of a thread's first function
SENTINEL32 = 0xFFFF_DEA0  # the same for 32-bit code
LOW_CONTEXT = 0x1480 + 8  # TEB.TlsSlots[1]: where wow64cpu.dll keeps the registers of 32-bit code
DOOR = 0x7FFF_FFFF_0000  # never valid in user space: descriptor table and the way into user mode
CODE32, CODE64, DATA = 0x23, 0x33, 0x2B  # segment selectors of Windows
USER_FLAGS, NESTED_TASK, SINGLE_STEP = 0x244DD5, 0x4000, 0x100  # in eflags: what iretq changes (RF lasts for one
# instruction only), what forbids it, and what ends it with an exception
ARITHMETIC = 0x8D5  # in eflags: carry, parity, adjust, zero, sign and overflow
LOW = 1 << 32
READY, LEFT = "back in 32-bit code", "does something else"
NUMBER = 0x3FFF  # the part of rax that selects a system call; WoW64 uses the upper half for itself
UNBACKED = "unbacked"
# Clock reads at one place, with no call in between, before Thaw checks whether the code only waits.  In more than 200
# threads of ordinary programs, the most was 24
SPINS = 1024
DAY = 864_000_000_000  # in units of 100 ns
STUBS = {"ntdll.dll": "ntdll", "win32u.dll": "win32u"}
ASK_FOR_ADDRESS = "kernel32.dll!GetProcAddress", "kernelbase.dll!GetProcAddress"
WOW64 = {"wow64cpu.dll": "ntdll", "wow64win.dll": "win32u"}  # make system calls for 32-bit programs

GPR = "rax rbx rcx rdx rsi rdi rbp rsp r8 r9 r10 r11 r12 r13 r14 r15 rip".split()
REGISTERS = GPR + ["eflags", "fs_base", "gs_base", "mxcsr", "fpcw"] + [f"ymm{i}" for i in range(16)]
NONVOLATILE = "rbx rsi rdi rbp r12 r13 r14 r15".split()
NONVOLATILE32 = "rbx rsi rdi rbp".split()
_ID = {name: getattr(ux, "UC_X86_REG_" + name.upper()) for name in REGISTERS}

LOADS = re.compile(r"mov ([esd]s), (\w+)$")  # of a segment register
NUMBERED = re.compile(r"(thread at 0x[0-9a-f]+|main thread|<timer)( \(\d+\)| \d+(?=>))")  # names from nt.process, nt.sync

PAGE_FLAGS = {
    "PAGE_NOACCESS": 1, "PAGE_READONLY": 2, "PAGE_READWRITE": 4, "PAGE_WRITECOPY": 8, "PAGE_EXECUTE": 0x10,
    "PAGE_EXECUTE_READ": 0x20, "PAGE_EXECUTE_READWRITE": 0x40, "PAGE_EXECUTE_WRITECOPY": 0x80,
    "PAGE_GUARD": 0x100, "PAGE_NOCACHE": 0x200, "PAGE_WRITECOMBINE": 0x400,
}  # fmt: skip


def poison(index: int) -> int:
    """Non-canonical value for a register that could not be recovered (r12-r15)."""
    return 0x0BAD_0000_0000_0000 | index << 40


@dataclass
class Limits:
    blocks: int = 3_000_000
    seconds: float = 20.0
    # Memory one trace may touch.  source: vm.max_map_count, Linux gives a process 65530 memory maps.  Unicorn takes two for
    # each page, and a trace can have a copy (Probe).  Mapping 8000 pages one by one took 38 seconds
    pages: int = 8192
    syscalls: int = 400  # calls that Thaw answers
    events: int = 20_000  # these, and the library calls that run for real
    repeats: int = 4  # identical calls, with nothing new in between, before the trace counts as a loop
    skips: int = 32  # library calls that may be cut short
    questions: int = 32


@dataclass
class Event:
    kind: str  # start, api, syscall, clock, stop
    name: str
    origin: str = ""  # direct, indirect, ntdll, win32u
    caller: str = ""
    target: str = ""
    detail: str = ""
    result: str = ""
    basis: str = ""
    action: str = ""  # what a multi-purpose call did, for example "connect"

    def key(self) -> Tuple:
        """What makes two events the same behaviour."""
        return self.kind, self.name, self.origin, self.caller, self.target, self.action


@dataclass
class Artifact:
    """Bytes the code produced: decrypted code, or data that left the process."""

    kind: str
    target: str
    data: bytes


@dataclass
class Frame:
    """A library call made by unbacked code that has not returned yet."""

    event: Event
    ret: int
    rsp: int
    saved: Dict[str, int]
    entry: int = 0
    width: int = 8  # size of a return address: 8, or 4 for 32-bit code
    direct: bool = False  # 32-bit code went to the system without any library
    args: Tuple[int, ...] = ()  # the first four, as they were at the call


@dataclass
class State:
    """Everything needed to continue a trace, independent of Unicorn."""

    regs: Dict[str, int]
    pages: Dict[int, bytes] = field(default_factory=dict)  # changed pages only
    world: kernel.World = field(default_factory=kernel.World)
    frames: List[Frame] = field(default_factory=list)
    last_unbacked: int = 0
    last_stub: int = 0
    pending: bool = False  # stopped at a system call that the thread had already made
    low: bool = False  # starts in 32-bit code
    number: Optional[int] = -1  # of the system call the thread is in, if the kernel remembers it; None: in no call
    blocks: int = 0
    seen: Counter = field(default_factory=Counter)


@dataclass
class Question:
    """A system call whose answer the image does not contain."""

    state: State  # right at the call, before any answer
    choice: str
    name: str
    target: str
    index: int  # position of the call in the trace
    caller: str = ""


class Process:
    """What all traces of one process share."""

    def __init__(self, source: Source, reply: Optional[bytes] = None):
        self.source = source
        self.reply = reply  # what the analyst says a server sends on each connection
        self.table = syscalls.build(source)
        self.stub_starts = sorted(self.table.stubs)
        self.low_memory = self._low_memory() if source.wow64 else 0
        self._exports: Dict[int, Dict[int, str]] = {}
        self.lookups = lookup.functions(source)
        self.guards: Dict[int, str] = {}
        for module in source.modules:
            checks, dispatches = pe.guard_pointers(source.read, module.base)
            self.guards.update({address: "check" for address in checks})
            self.guards.update({address: "dispatch" for address in dispatches})

    def _low_memory(self) -> int:
        """Free address range below 2 GB, for memory that a 32-bit program allocates."""
        best, last = (0, 0x1000_0000), 0x1000_0000
        for region in self.source.regions + [Region(0x7FFE_0000, 0x7FFE_0000)]:
            if region.start > 0x7FFE_0000:
                break
            best = max(best, (region.start - last, last))
            last = max(last, region.end + 0xFFFF & ~0xFFFF)
        return best[1]

    def export_at(self, module: Module, address: int) -> str:
        if module.base not in self._exports:
            table: Dict[int, str] = {}
            for name, target in pe.exports(self.source.read, module.base).items():
                if target not in table or name.startswith("Nt"):
                    table[target] = name
            self._exports[module.base] = table
        return self._exports[module.base].get(address, "")

    def stub_at(self, address: int) -> int:
        """Start of the ntdll/win32u stub that contains this address, 0 if none."""
        index = bisect.bisect_right(self.stub_starts, address) - 1
        if index >= 0 and address - self.stub_starts[index] < syscalls.STUB_LENGTH:
            return self.stub_starts[index]
        return 0

    def waiting_in(self, state: State) -> str:
        """Name of the system call a frozen thread is in, "" if none.

        Some calls cannot simply return: a message loop would take a result of 0 for the
        order to quit.  The state then goes back to the call, so that it gets an answer.
        If the thread looks up a host name, it goes back to the start of the function that does this.
        """
        if state.number is None or self.source.read(state.regs["rip"] - 2, 2) not in (b"\x0f\x05", b"\xcd\x2e"):
            return ""
        stub = self.stub_at(state.regs["rip"] - 1)
        name, number = self.table.stubs.get(stub, ("", state.number & NUMBER))
        name = name or self.table.names.get(number, "")
        start = retrace.rewind(self.source, self.lookups, state.regs)
        if start:
            again = replace(state, regs={**state.regs, **start})
            if Engine(self, again)._lookup(start["rip"]):
                caller = int.from_bytes(self.source.read(start["rsp"], 8) or b"", "little")
                known = self.source.is_image_backed(caller) and not self.source.is_changed_program(caller)
                state.regs, state.last_unbacked = again.regs, 0 if known else caller
                return f"{name} for {self.lookups[start['rip']]}"
        if kernel.is_reissued(name, state.world):
            state.regs.update(rip=state.regs["rip"] - 2, rax=number)
            state.last_stub, state.pending = stub, True
        return name


class Engine:
    def __init__(self, process: Process, state: State, limits: Optional[Limits] = None, explore=True):
        self.process, self.source = process, process.source
        self.limits = limits or Limits()
        self.explore = explore
        self.events: List[Event] = []
        self.questions: List[Question] = []
        self.artifacts: List[Artifact] = []
        self.assumed_zero = 0
        self.stop = ""

        self.world = state.world.clone()
        self.frames = [replace(f, event=copy.copy(f.event)) for f in state.frames]
        self.last_unbacked, self.last_stub = state.last_unbacked, state.last_stub
        self.pending, self.low, self.blocks = state.pending, state.low, state.blocks
        if process.low_memory and self.world.next_base == kernel.SYNTHETIC_BASE:
            self.world.next_base = process.low_memory
        self.seen = Counter(state.seen)
        self._block_limit = self.blocks + self.limits.blocks
        self._deadline = time.monotonic() + self.limits.seconds
        self._zones: Dict[int, object] = {}
        self._zone = UNBACKED if state.last_unbacked else None
        self._checked: Dict[int, object] = {}
        self._special: set = set()
        self._mapped: Dict[int, Optional[bytes]] = {}  # page -> bytes in the image
        self._skips = self._answered = self._compared = 0
        self._until_low = self._late = False
        self._reads: Counter = Counter()  # place that reads the clock -> how often since the last event
        self._quiet = self._skipped = 0  # number of events at that time; time skipped by the last event of kind "clock"
        self._looking = self.limits.seconds  # that may go into looking at loops, on top of what the trace itself has
        self._reset()

        self.uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        self.uc.ctl_set_cpu_model(ux.UC_CPU_X86_HASWELL)
        if self.source.wow64:
            self._enter_user_mode()
        else:  # Unicorn does not need them, but a program that saves its registers does
            self.uc.reg_write(ux.UC_X86_REG_CS, CODE64)
            self.uc.reg_write(ux.UC_X86_REG_SS, DATA)
        for address, data in state.pages.items():
            if not self._map(address, data):
                break
            self._mapped[address] = None
        for name, value in state.regs.items():
            self.uc.reg_write(_ID[name], value)
        hook = self.uc.hook_add
        hook(unicorn.UC_HOOK_BLOCK, self._on_block)
        hook(unicorn.UC_HOOK_MEM_UNMAPPED, self._on_unmapped)
        hook(unicorn.UC_HOOK_INTR, self._on_interrupt)
        hook(unicorn.UC_HOOK_INSN, self._on_syscall, None, 1, 0, ux.UC_X86_INS_SYSCALL)
        hook(unicorn.UC_HOOK_INSN, self._on_cpuid, None, 1, 0, ux.UC_X86_INS_CPUID)

    def _enter_user_mode(self, code: int = CODE64, rip: int = DOOR + 8) -> None:
        """Let the code switch between 64-bit and 32-bit mode by itself, as WoW64 does.

        That takes the descriptors of Windows, and privilege level 3 to use them.
        """
        if code == CODE64:
            flat = lambda access, flags: struct.pack("<HHBBBB", 0xFFFF, 0, 0, access, flags << 4 | 0xF, 0)  # noqa: E731
            table = bytes(0x20) + flat(0xFB, 0xC) + flat(0xF3, 0xC) + flat(0xFB, 0xA) + bytes(0x48)
            self.uc.mem_map(DOOR, PAGE)
            self.uc.mem_write(DOOR, b"\x48\xcf")  # iretq
            self.uc.mem_write(DOOR + 0x100, table)
            self.uc.reg_write(ux.UC_X86_REG_GDTR, (0, DOOR + 0x100, len(table) - 1, 0))
        rsp, flags = self.reg("rsp"), self.reg("eflags")
        self.uc.mem_write(DOOR + 0x800, struct.pack("<5Q", rip, code, flags | 0x202, rsp, DATA))
        self.set_reg("rsp", DOOR + 0x800)
        self.uc.emu_start(DOOR, rip, count=1)

    def run_to_low(self) -> bool:
        """Run a frozen WoW64 thread until its 32-bit code continues.

        By then the 64-bit side has set up the registers it needs for the next system call.
        """
        self._until_low = True
        self.run()
        return self.stop == READY

    def is_low(self) -> bool:
        """Whether 32-bit code is running."""
        return self.source.wow64 and self.uc.reg_read(ux.UC_X86_REG_CS) == CODE32

    def _reset(self) -> None:
        self._trap = False
        self._fault = ""
        self._exception = ""
        self._next: Optional[int] = None
        self._spun = False

    # --- registers and memory ---------------------------------------------------------

    def reg(self, name: str) -> int:
        return self.uc.reg_read(_ID[name])

    def set_reg(self, name: str, value: int) -> None:
        self.uc.reg_write(_ID[name], value & MASK64)

    def _allocation(self, address: int) -> Optional[Tuple[int, int, int]]:
        for base, (size, protection) in self.world.allocations.items():
            if base <= address < base + size:
                return base, size, protection
        return None

    def unmapped(self, address: int) -> bool:
        """Whether the trace took away what the image has there."""
        region = self.source.region_at(address)
        return region is not None and region.start in self.world.unmapped

    def region_at(self, address: int) -> Optional[Region]:
        return None if self.unmapped(address) else self.source.region_at(address)

    def is_mapped(self, address: int) -> bool:
        return bool(self._allocation(address) or self.region_at(address))

    def protection(self, address: int, first: bool = False) -> int:
        """The protection of a page, or the ``first`` one: that with which its memory was reserved or mapped."""
        page = address & ~(PAGE - 1)
        if page in self.world.protections and not first:
            return self.world.protections[page]
        allocation = self._allocation(address)
        if allocation:
            return allocation[2]
        region = self.region_at(address)
        return sum(PAGE_FLAGS.get(name, 0) for name in region.protection.split("|")) or 4 if region else 1

    def extent(self, address: int) -> Tuple[int, int, int, int, int]:
        """(start, size, protection, state, type) for NtQueryVirtualMemory."""
        allocation = self._allocation(address)
        if allocation:
            kind = MEM_MAPPED if allocation[0] in self.world.views else MEM_PRIVATE
            return allocation[0], allocation[1], self.protection(address), 0x1000, kind
        region = self.region_at(address)
        if region:
            kind = region.kind or (MEM_PRIVATE if region.private else MEM_IMAGE if region.path else MEM_MAPPED)
            kind = MEM_MAPPED if kind == MEM_PAGE_FILE else kind
            return region.start, region.end - region.start, self.protection(address), 0x1000, kind
        page = address & ~(PAGE - 1)
        following = [r.start for r in self.source.regions if r.start > page and r.start not in self.world.unmapped] + [1 << 47]
        return page, max(min(following) - page, PAGE), 1, 0x10000, 0

    def _load(self, page: int) -> bool:
        if page in self._mapped:
            return True
        if len(self._mapped) >= self.limits.pages:
            self._halt("memory limit reached")
            return False
        if self._allocation(page):
            data = ZERO_PAGE
        elif self.unmapped(page):
            return False
        else:
            data, status = self.source.page(page)
            if data is None:
                return False
            self.assumed_zero += status == ZERO
        if not self._map(page, data):
            return False
        self._mapped[page] = data
        return True

    def _map(self, page: int, data: bytes) -> bool:
        """Put a page into Unicorn.  If the system has no memory for it, the trace ends."""
        try:
            self.uc.mem_map(page, PAGE)
        except unicorn.UcError as error:  # in a hook, Unicorn would drop it and report an invalid access of the program
            if error.errno != unicorn.UC_ERR_NOMEM:
                raise
            self._halt("memory limit reached")
            return False
        self.uc.mem_write(page, data)
        return True

    def ensure(self, address: int, size: int) -> bool:
        page = address & ~(PAGE - 1)
        while page < address + size:
            if not self._load(page):
                self._fault = self._why(page if page > address else address)
                return False
            page += PAGE
        return True

    def _why(self, address: int) -> str:
        for index in range(12, 16):
            if (address & (1 << 52) - 1) >> 40 == (poison(index) & (1 << 52) - 1) >> 40:
                return f"needs r{index}, which could not be recovered from the image"
        if address >> 47:
            return f"non-canonical or kernel address {address:#x}"
        status = ABSENT if self.unmapped(address) else self.source.page(address)[1]
        return f"{self.source.describe(address)} is {status}"

    def read(self, address: int, size: int) -> Optional[bytes]:
        fault = self._fault
        if size < 0 or address >> 47 or not self.ensure(address, size):
            self._fault = fault
            return None
        return bytes(self.uc.mem_read(address, size)) if size else b""

    def write(self, address: int, data: bytes) -> None:
        fault = self._fault
        if data and not address >> 47 and self.ensure(address, len(data)):
            avx.put(self.uc, address, data)
        self._fault = fault

    def content(self, page: int) -> int:
        """Tells apart what a page held at different times, 0 as long as it is what the image has."""
        if page not in self._mapped:
            return 0
        data = bytes(self.uc.mem_read(page, PAGE))
        return 0 if data == self._mapped[page] else zlib.crc32(data) or 1

    def touched(self, base: int, size: int) -> List[int]:
        """Pages of this range that the trace has read or written."""
        if size >> 12 < len(self._mapped):
            return [page for page in range(base, base + size, PAGE) if page in self._mapped]
        return [page for page in self._mapped if base <= page < base + size]

    def unmap(self, base: int, size: int) -> None:
        for page in [p for p in self._mapped if base <= p < base + size]:
            del self._mapped[page]
            self.uc.mem_unmap(page, PAGE)
        self._zones.clear()

    def release(self) -> None:
        """Give back the memory of a trace that is over.  Do not read from it afterwards.

        The hooks and Unicorn refer to each other, so Python alone would free it much later.
        """
        self.unmap(0, 1 << 64)

    def unmap_view(self, base: int, size: int) -> None:
        """Take a view of a section away, and all that is known about its pages."""
        if base in self.world.allocations:
            self.keep_allocation(base)
            del self.world.allocations[base]
            self.world.views.discard(base)
            # A program that goes through a list in shared memory maps it and takes it away again for every entry
            self._answered -= 2  # so neither of these two calls counts
        else:
            self.keep_revived(base, base + size)
            self.world.unmapped.add(base)
        for page in [p for p in self.world.protections if base <= p < base + size]:
            del self.world.protections[page]
        self.unmap(base, size)

    def changed_pages(self) -> Dict[int, bytes]:
        changed = {}
        for page, original in self._mapped.items():
            data = bytes(self.uc.mem_read(page, PAGE))
            if data != original:
                changed[page] = data
        return changed

    def snapshot(self) -> State:
        return State(
            {name: self.reg(name) for name in REGISTERS}, self.changed_pages(), self.world.clone(),
            [replace(f, event=copy.copy(f.event)) for f in self.frames],
            self.last_unbacked, self.last_stub, self.pending, self.is_low(), blocks=self.blocks, seen=Counter(self.seen),
        )  # fmt: skip

    # --- clock ------------------------------------------------------------------------

    def clock(self) -> int:
        """Current time of the frozen system, plus whatever the trace slept."""
        data = self.source.read(SHARED_DATA + 0x14, 8)
        return (struct.unpack("<Q", data)[0] if data else 0) + self.world.elapsed

    def ticks(self) -> int:
        """What ``rdtsc`` returns.  Assumed: a processor with 3 GHz that takes 20 ticks for a basic block."""
        return self.clock() * 300 + self.blocks * 20

    def advance_clock(self, interval: int) -> None:
        self.world.elapsed += interval
        for offset, unit in ((0x08, 1), (0x14, 1), (0x320, 156250)):
            original = self.source.read(SHARED_DATA + offset, 8)
            if original:
                value = struct.unpack("<Q", original)[0] + self.world.elapsed // unit
                packed = struct.pack("<Q", value & MASK64)
                self.write(SHARED_DATA + offset, packed + packed[4:])

    def _spins(self, address: int) -> bool:
        """Count that the clock is read here.  Whether it is time to find out if the thread waits for a certain time."""
        if self._quiet != len(self.events):
            self._quiet = len(self.events)
            self._reads.clear()
        self._reads[address] += 1
        count = self._reads[address]
        # If it does not, ask again after twice as many
        return count >= SPINS and not count & count - 1 and self._looking > 0

    def _skip_wait(self) -> None:
        """If the thread does nothing but wait for a certain time, let that time come."""
        begin = time.monotonic()
        probe = Probe(self, self._looking)
        probe.run()
        probe.release()
        spent = time.monotonic() - begin  # a copy with thousands of pages takes seconds
        self._looking -= spent
        self._deadline += spent
        if probe.stop != LEFT:
            return
        self._reads.clear()
        self.advance_clock(probe.passed())
        rip = self.reg("rip")
        place, name = self.source.describe(rip), avx.describe(self._code(rip, MAX_INSTRUCTION), rip, self.is_low())
        last = self.events[-1] if self.events else None
        if not last or (last.kind, last.name, last.caller) != ("clock", name, place):
            self._skipped = 0
            self.events.append(Event("clock", name, caller=place, basis=kernel.ASSUMED))
        self._skipped += probe.passed()
        self.events[-1].detail = f"spins on the clock, {self._skipped / 10_000_000:.3f} s skipped"

    # --- hooks ------------------------------------------------------------------------

    def zone(self, address: int):
        number = address >> 12
        zone = self._zones.get(number)
        if zone is None:
            gone = self.unmapped(address)
            changed = not gone and self.source.is_changed_program(address)  # what it is now did not come from its file
            zone = None if gone or changed else self.source.module_at(address)
            if zone is None:
                backed = not gone and not changed and not self._allocation(address) and self.source.is_image_backed(address)
                zone = "file" if backed else UNBACKED
            self._zones[number] = zone
        return zone

    def _on_block(self, uc, address, size, _):
        if address == DOOR:
            return
        if self._late:
            # source: tb_link_page and cpu_restore_state in Unicorn 2.1.4.  A block whose page it got only while it fetched
            # the code belongs to no page: it would not notice when the code changes.  Stopping drops the block
            self._late = False
            self._redirect(address)
            return
        if self._until_low and self.is_low():
            self._halt(READY)
            return
        self.blocks += 1
        zone = self._zones.get(address >> 12) or self.zone(address)
        if zone is UNBACKED:
            if address in self.world.stand_ins:
                self._redirect(address)  # to be answered, there is no code
                return
            code = bytes(uc.mem_read(address, size))
            if self._checked.get(address) != code:  # also catches self-modifying code
                self._checked[address] = code
                if self._instrument(address, code):
                    return
            if self.frames:
                self._returned(address)
            self.last_unbacked = address
        else:
            if self._lookup(address):
                self._redirect(address)  # to be answered before its first instruction
                return
            if address not in self._checked:
                self._checked[address] = True
                if self._instrument(address, bytes(uc.mem_read(address, size))):
                    return
            if self._zone is UNBACKED:
                self._entered(zone, address)
            if address in self.process.table.stubs:
                self.last_stub = address
            elif address in self.process.guards:
                # Control Flow Guard: the bitmap is rarely in the image, so go straight on
                rsp = self.reg("rsp")
                if self.process.guards[address] == "dispatch":
                    self._redirect(self.reg("rax"))
                else:
                    width = 4 if self.is_low() else 8
                    self.set_reg("rsp", rsp + width)
                    self._redirect(int.from_bytes(uc.mem_read(rsp, width), "little"))
        self._zone = zone
        if self.blocks >= self._block_limit:
            self._halt("instruction budget used up")
        elif not self.blocks & 0xFFF and time.monotonic() > self._deadline:
            self._halt("time limit reached")

    def _redirect(self, address: int) -> None:
        self._next = address
        self.uc.emu_stop()

    def _halt(self, reason: str) -> None:
        self.stop = self.stop or reason
        self.uc.emu_stop()

    def _instrument(self, address: int, code: bytes) -> bool:
        """Hook instructions Unicorn must not execute.  True if the block must restart."""
        # A block ends in the middle of an instruction that Unicorn cannot decode
        end = address + len(code)
        found = avx.find(self._code(address, len(code) + MAX_INSTRUCTION - 1), address, self.is_low())
        new = [a for a in found if a < end and a not in self._special]
        for special in new:
            self._special.add(special)
            self.uc.hook_add(unicorn.UC_HOOK_CODE, self._on_special, begin=special, end=special)
        if new:
            self.uc.ctl_remove_cache(address, address + len(code))
            self.blocks -= 1
            self._redirect(address)
        return bool(new)

    def _code(self, address: int, size: int) -> bytes:
        """Code bytes, fewer than ``size`` if the following page is unavailable."""
        room = PAGE - (address & (PAGE - 1))
        while room < size and self.read(address + room, 1) is not None:
            room += PAGE
        return bytes(self.uc.mem_read(address, min(size, room)))

    def _on_special(self, uc, address, size, _):
        code = self._code(address, MAX_INSTRUCTION)  # size is too small for undecodable ones
        host = size <= MAX_INSTRUCTION and avx.HOST.fullmatch(code[:size])
        if host and b"\xf0" in host[1]:  # LOCK: an exception on a real CPU, but Unicorn does not mind
            self._exception = "exception: invalid instruction"
            self._redirect(address)
        elif host and host[2][0] == 0xC7:  # rdrand, rdseed
            self._draw(address, avx.describe(code, address, self.is_low()).split()[1])
            self.set_reg("rip", address + size)
        elif host:  # rdtsc, rdtscp
            if self._spins(address):
                self._spun = True
                return self._redirect(address)
            ticks = self.ticks() & MASK64
            self.set_reg("rax", ticks & 0xFFFFFFFF)
            self.set_reg("rdx", ticks >> 32)
            if host[2][0] == 1:
                self.set_reg("rcx", 0)
            self.set_reg("rip", address + size)
        elif code[0] in (0xC4, 0xC5, 0x62):  # stale hooks on rewritten code fall through
            low = self.is_low()
            if not avx.execute(uc, code, address, self.ensure, low):
                self._exception = self._fault or f"unsupported instruction {avx.describe(code, address, low)}"
                self._redirect(address)
        elif self.source.wow64:
            load = re.match(r"mov gs, (\w+)$", avx.describe(code, address))
            if load and uc.reg_read(getattr(ux, "UC_X86_REG_" + load[1].upper())) & 0xFFFF == DATA:
                self.set_reg("rip", address + size)  # wow64cpu.dll does this and then needs the TEB, which Unicorn would forget
        else:
            text = avx.describe(code, address)
            load = LOADS.match(text)
            if text == "iretq":
                self._return_from_interrupt(address)
            elif load and uc.reg_read(getattr(ux, "UC_X86_REG_" + load[2].upper())) & 0xFFFF == DATA:
                # Without the descriptors of Windows, Unicorn refuses the value that every program starts with
                uc.reg_write(getattr(ux, "UC_X86_REG_" + load[1].upper()), DATA)
                self.set_reg("rip", address + size)

    def _on_unmapped(self, uc, access, address, size, value, _):
        self._late |= access == unicorn.UC_MEM_FETCH_UNMAPPED
        return self.ensure(address, size)

    def _on_syscall(self, uc, _):
        self._trap = True
        uc.emu_stop()

    def _on_interrupt(self, uc, number, _):
        if number == 0x2E:
            self._trap = True
        else:
            names = {0: "division by zero", 1: "single step", 3: "breakpoint", 6: "invalid instruction", 13: "general protection fault", 0x29: "fast fail"}
            self._exception = f"exception: {names.get(number, number)}"
        uc.emu_stop()

    def _on_cpuid(self, uc, _):
        leaf = self.reg("rax") & 0xFFFFFFFF
        values = {
            0: (0xD, 0x756E6547, 0x6C65746E, 0x49656E69),  # GenuineIntel
            1: (0x306C3, 0x00100800, 0x7FFAFBFF & ~(1 << 27 | 1 << 28), 0xBFEBFBFF),
        }.get(leaf, (0, 0, 0, 0))
        for name, value in zip(("rax", "rbx", "rcx", "rdx"), values):
            self.set_reg(name, value)
        return 1

    def _read_processor(self) -> bool:
        """Run ``rdpid``, which Unicorn does not know.  False if the next instruction is another one.

        The number is always 0, as for ``rdtscp`` and ``cpuid``: where the thread would run next is not in the image.
        """
        rip = self.reg("rip")
        code = self._code(rip, MAX_INSTRUCTION)
        name, _, register = avx.describe(code, rip, self.is_low()).partition(" ")
        if name != "rdpid" or b"\xf0" in code[: code.find(b"\x0f\xc7")]:  # with LOCK it is an exception
            return False
        self.set_reg("r" + register[1:], 0)  # ecx is rcx here: 32-bit writes clear the upper half
        self.set_reg("rip", rip + code.index(b"\x0f\xc7") + 3)
        return True

    def _draw(self, address: int, register: str) -> None:
        """Do what ``rdrand`` and ``rdseed`` do, with a made-up number.

        It depends on the place and on how far the trace is, so the same trace always gets the same numbers.
        """
        digest = hashlib.sha256(struct.pack("<QQ", self.blocks, address)).digest()
        number = int.from_bytes(digest[:8], "little")
        if register[0] == "e" or register[-1] == "d":  # eax, r8d: this clears the upper half of rax, r8
            register, number = "r" + register[1:].removesuffix("d"), number & 0xFFFFFFFF
        self.uc.reg_write(getattr(ux, "UC_X86_REG_" + register.upper()), number)
        self.set_reg("eflags", self.reg("eflags") & ~ARITHMETIC | 1)  # carry: there was a number

    def _return_from_interrupt(self, address: int) -> None:
        """Do what ``iretq`` does, the last instruction of ``RtlRestoreContext``.

        Unicorn needs the descriptors of Windows for it, and in 64-bit programs it does not have them.  It must not
        even try: after one general protection fault, it takes the next one for a double fault and then gives up.
        """
        rsp, flags = self.reg("rsp"), self.reg("eflags")
        if not self.ensure(rsp, 40):
            self._exception = self._fault
            return self._redirect(address)
        values = target, code, new, stack, data = struct.unpack("<5Q", self.uc.mem_read(rsp, 40))
        # Only the lower part of some counts, and RtlRestoreContext leaves the rest as it was
        parts = zip(values, (MASK64, 0xFFFF, 0xFFFFFFFF, MASK64, 0xFFFF))
        unknown = [value for value, part in parts if value >> 48 == poison(0) >> 48 and value & part in (value, 0)]
        if unknown or target >> 47:
            self._exception = self._why(unknown[0] if unknown else target)
        elif (code & 0xFFFF, data & 0xFFFF) == (CODE32, DATA):
            self._exception = "iretq to 32-bit code, which cannot be followed in a 64-bit program"
        elif (code & 0xFFFF, data & 0xFFFF) != (CODE64, DATA) or flags & NESTED_TASK:
            self._exception = "exception: general protection fault"
        else:
            self.set_reg("eflags", flags & ~USER_FLAGS | new & USER_FLAGS)
            self.set_reg("rsp", stack)
            if flags & SINGLE_STEP:  # the old one counts, and the exception comes after the jump
                self._exception = "exception: single step"
                self.set_reg("rip", target)
            return self._redirect(target)
        self._redirect(address)

    # --- library calls ------------------------------------------------------------------

    def _entered(self, zone, address: int) -> None:
        """Control went from unbacked code into a module."""
        rsp, low = self.reg("rsp"), self.is_low()
        width = 4 if low else 8
        data = self.read(rsp, width)
        ret = int.from_bytes(data, "little") if data else 0
        if not data or ret in (SENTINEL, SENTINEL32) or self.zone(ret) is not UNBACKED or address in self.process.guards:
            return  # a return into the library, not a call
        if not self.is_mapped(ret):
            return  # the same, at the very end of the stack
        name = self.function_at(address)
        values = self._first_arguments(rsp)  # how many there are is unknown, so show four
        event = Event("api", name, caller=f"{ret:#x}", detail=self._shown(values))
        direct = low and getattr(zone, "name", "") == "wow64cpu.dll"  # call fs:[0xC0], a direct system call
        if not direct:
            self.events.append(event)
            if len(self.events) >= self.limits.events:
                self._halt("event limit reached")
        saved = {r: self.reg(r) for r in (NONVOLATILE32 if low else NONVOLATILE)}
        self.frames.append(Frame(event, ret, rsp, saved, address, width, direct, values))
        del self.frames[:-64]

    def _first_arguments(self, rsp: int) -> Tuple[int, ...]:
        """Four arguments of a function that begins now, with its return address at ``rsp``."""
        if self.is_low():
            return struct.unpack("<4I", self.read(rsp + 4, 16) or bytes(16))
        return tuple(self.reg(r) for r in ("rcx", "rdx", "r8", "r9"))

    def _shown(self, values: Sequence[int]) -> str:
        return ", ".join(self._string(value) or f"{value:#x}" for value in values)

    def _string(self, address: int) -> str:
        """The text an argument points to, if it looks like text."""
        if address < 0x10000 or address >> 47 or not self.is_mapped(address):
            return ""
        data = self.read(address, min(128, PAGE - (address & (PAGE - 1)))) or b""
        narrow = data.split(b"\0")[0]
        if len(narrow) >= 4 and all(32 <= b < 127 for b in narrow):
            return repr(narrow.decode())
        wide = data[: len(data) & ~1].decode("utf-16-le", "replace").split("\0")[0]
        if len(wide) >= 4 and all(32 <= ord(ch) < 127 for ch in wide):
            return "L" + repr(wide)
        return ""

    def _returned(self, address: int) -> None:
        rsp = self.reg("rsp")
        while self.frames and rsp > self.frames[-1].rsp:
            frame = self.frames.pop()
            # 32-bit functions usually remove their arguments as well
            if address == frame.ret and (rsp == frame.rsp + 8 if frame.width == 8 else rsp >= frame.rsp + 4):
                frame.event.result = f"{self.reg('rax'):#x}"

    def _read_windows(self, address: int, size: int) -> Optional[bytes]:
        """Memory where a file of Windows is mapped.  ``avx.callee_pop`` is wrong for some code of other compilers.

        Delphi, which much malware is written in, also ends a part of a function with ``ret``: "try ... finally".
        """
        region = self.region_at(address)
        return self.read(address, size) if region and region.path.lower().startswith("\\windows\\") else None

    def _skip_call(self, reason: str) -> str:
        """Return from a library call that cannot be followed any further.  Why the trace has to end, "" if it goes on.

        The result is 0, unless ``lookup`` knows what the function has to return.
        """
        rip = self.reg("rip")
        zone, end = self.zone(rip), f"{reason} (at {self.source.describe(rip)})"
        if self._zone is UNBACKED and zone is not UNBACKED and self.is_mapped(rip):
            self._entered(zone, rip)  # not even the first instruction could be fetched
        if not self.frames or zone is UNBACKED or self._skips >= self.limits.skips:
            return end
        frame, extra = self.frames[-1], 0
        if frame.width == 4:
            if not self.is_low():
                return end
            extra = avx.callee_pop(self._read_windows, frame.entry)
            extra = stdcall.SIZES.get(frame.event.name, -1) if extra < 0 else extra
            if extra < 0:  # with a wrong stack, all that follows would be made up
                return f"{end}, and the size of the arguments of {frame.event.name} is unknown"
        self._skips += 1
        self.frames.pop()
        for name, value in frame.saved.items():
            self.set_reg(name, value)
        self.set_reg("rsp", frame.rsp + frame.width + extra)
        self.set_reg("rip", frame.ret)
        result, remark, basis = 0, "", kernel.ASSUMED
        known = self.process.lookups.get(frame.entry, "")
        if known and lookup.FUNCTIONS[known][0] != lookup.FREE:  # what is freed here is real, or the code would not have run
            reply = lookup.answer(self._lookup_call(known, frame.rsp, frame.args))
            result, remark, basis = reply.status, f"; {reply.detail}", reply.basis
        elif frame.event.name in ASK_FOR_ADDRESS:
            result = self._stand_in(*frame.args[:2])
            remark = "; made-up address" if result else ""
        self.set_reg("rax", result)
        self._zone = UNBACKED
        frame.event.result, frame.event.basis = f"{result:#x} (cut short: {reason}{remark})", basis
        return ""

    def _stand_in(self, module: int, name: int) -> int:
        """An address for a function that Windows has, although the image does not tell where.  0 if it may have none."""
        found = self.source.module_at(module)
        function = f"{found.name}!{pe.cstring(self.read, name)}" if found and found.base == module else ""
        if function not in stdcall.SIZES:
            return 0
        known = [address for address, other in self.world.stand_ins.items() if other == function]
        address = known[0] if known else kernel.reserve(self.world, PAGE, PAGE_FLAGS["PAGE_EXECUTE_READ"])
        self.world.stand_ins[address] = function
        return address

    def _answer_stand_in(self, address: int) -> None:
        """Return from a function that ``_stand_in`` made an address up for."""
        name, rsp, width = self.world.stand_ins[address], self.reg("rsp"), 4 if self.is_low() else 8
        ret = int.from_bytes(self.read(rsp, width) or b"", "little")
        shown = self._shown(self._first_arguments(rsp))
        result = "0x0 (cut short: its address is not in the image)"
        self.events.append(Event("api", name, "", self.source.describe(ret), "", shown, result, kernel.ASSUMED))
        self.set_reg("rax", 0)
        self.set_reg("rsp", rsp + width + (stdcall.SIZES[name] if width == 4 else 0))
        self.set_reg("rip", ret)
        self._count((name, ret, len(self.events)))

    def _lookup_call(self, name: str, rsp: int, first: Tuple[int, ...], choice: Optional[str] = None) -> kernel.Call:
        """A call to one of ``Process.lookups``, with its return address at ``rsp``."""
        width, count = 4 if self.is_low() else 8, lookup.FUNCTIONS[name][1]
        more = self.read(rsp + 5 * width, 4 * width) or bytes(4 * width)
        return kernel.Call(name, self, [*first, *struct.unpack("<4I" if width == 4 else "<4Q", more)][:count], choice)

    def _lookup(self, address: int, choice: Optional[str] = None) -> Optional[kernel.Call]:
        """The call that begins at this address, if ``lookup`` answers it as a whole."""
        name = self.process.lookups.get(address)
        if not name:
            return None
        rsp = self.reg("rsp")
        call = self._lookup_call(name, rsp, self._first_arguments(rsp), choice)
        return call if lookup.applies(call) else None

    def _answer_lookup(self, call: kernel.Call) -> None:
        """Return from one of ``Process.lookups`` without running it."""
        rsp, width = self.reg("rsp"), 4 if self.is_low() else 8
        ret = int.from_bytes(self.read(rsp, width) or b"", "little")
        caller = self.source.describe(ret)
        self._ask(call, lookup.alternatives, caller, lookup.host(call))
        shown = self._shown(call.args)
        reply = lookup.answer(call)
        result = f"{reply.status:#x} (cut short: {reply.detail})"
        self.events.append(Event("api", call.name, "", caller, reply.target, shown, result, reply.basis, reply.action))
        self.set_reg("rax", reply.status)
        self.set_reg("rsp", rsp + width + (4 * len(call.args) if width == 4 else 0))  # 32-bit: stdcall
        self.set_reg("rip", ret)
        # Without a host it asks nothing, so it says nothing about a loop either.  At the end: service or kind of record
        self._count((call.name, ret, reply.target or len(self.events), *call.args[1:2]))

    # --- system calls -------------------------------------------------------------------

    def _origin(self, instruction: int, number: int) -> Tuple[str, str]:
        zone = self.zone(instruction)
        if zone is UNBACKED:
            # For a small wrapper ("syscall; ret") the interesting place is its caller
            top = self.read(self.reg("rsp"), 8) if self.read(instruction + 2, 1) == b"\xc3" else None
            ret = struct.unpack("<Q", top)[0] if top else 0
            return "direct", f"{ret if self.zone(ret) is UNBACKED and self.is_mapped(ret) else instruction:#x}"
        if self.frames and self.frames[-1].direct:
            return "direct", f"{self.frames[-1].ret:#x}"
        stub = self.process.stub_at(instruction)
        caller = f"{self.frames[-1].ret:#x}" if self.frames else f"{self.last_unbacked:#x}" if self.last_unbacked else "library"
        if not stub and self.source.wow64 and getattr(zone, "name", "") in WOW64:
            return WOW64[zone.name], caller
        if not stub:
            return "direct", self.source.describe(instruction)
        # A genuine call runs the stub from its first instruction with its own number
        if self.last_stub != stub or self.process.table.stubs[stub][1] != number:
            return "indirect", caller
        return STUBS.get(getattr(zone, "name", ""), "ntdll"), caller

    def _low_stack(self) -> int:
        """Where the stack of 32-bit code was when it last asked wow64cpu.dll for a system call, 0 if there is none."""
        slot = self.read(self.reg("gs_base") + LOW_CONTEXT, 8) if self.source.wow64 else None
        return int.from_bytes(slot and self.read(int.from_bytes(slot, "little") + 4 + 0xC4, 4) or b"", "little")

    def _call(self, choice: Optional[str] = None) -> None:
        after = self.reg("rip")
        number = self.reg("rax") & NUMBER
        name = self.process.table.names.get(number, f"syscall {number:#x}")
        origin, caller = self._origin(after - 2, number)
        stack = self.read(self.reg("rsp") + 0x28, 8 * 8) or bytes(64)
        args = [self.reg(r) for r in ("r10", "rdx", "r8", "r9")] + list(struct.unpack("<8Q", stack))
        for index in kernel.NARROW.get(name, ()):
            args[index] &= 0xFFFFFFFF
        call = kernel.Call(name, self, args, choice, self.pending)

        self._ask(call, kernel.alternatives, caller)
        reply = kernel.answer(call)
        for question in reversed(self.questions):
            if question.index != len(self.events):
                break
            question.target = reply.target
        detail = reply.detail
        if reply.basis == kernel.UNMODELLED and not detail:
            detail = ", ".join(f"{a:#x}" for a in args[:4])
        status = reply.status & 0xFFFFFFFF
        self.events.append(
            Event("syscall", name, origin, caller, reply.target, detail, kernel.status_name(status), reply.basis, reply.action)
        )
        if reply.data:
            self.artifacts.append(Artifact(reply.data_kind, reply.target, reply.data))
        self.last_stub, self.pending = 0, False
        for register, value in (reply.registers or {"rcx": after, "r11": self.reg("eflags"), "rax": status}).items():
            self.set_reg(register, value)
        if reply.registers:
            self.frames.clear()  # the stack may be a different one now
        # Transfers through one buffer look alike, so also compare what was transferred.  Calls that a library
        # function makes for different reasons look alike, too, but its stack differs
        content = (self.reg("rsp"), self._low_stack(), reply.action, reply.detail, reply.position, zlib.crc32(reply.data or b""))
        repeated = (name, after, caller, tuple(args[:4]), reply.target, status, content)
        if reply.stop:
            self.stop = reply.stop
        else:
            self._count(repeated)

    def _ask(self, call: kernel.Call, alternatives, caller: str, target: str = "") -> None:
        """Keep the state in which the call could get another answer."""
        if self.explore and not call.choice and len(self.questions) < self.limits.questions:
            others = alternatives(call)
            state = self.snapshot() if others else None
            self.questions += [Question(state, other, call.name, target, len(self.events), caller) for other in others]

    def _count(self, call: Tuple) -> None:
        # Something the trace never did before is progress: from there on, every earlier call counts as one.
        # The model numbers threads that begin at one address; the next number is nothing new
        new, self._compared = self.events[self._compared :], len(self.events)
        done = {(*event.key()[:4], NUMBERED.sub(r"\1", event.target), event.action) for event in new}
        if not done <= self.seen.keys():
            self.seen = Counter(done | self.seen.keys())
        self.seen[call] += 1
        self._answered += 1
        if self.seen[call] >= self.limits.repeats:
            self.stop = f"loop: same call {self.limits.repeats} times"
        elif self._answered >= self.limits.syscalls or len(self.events) >= self.limits.events:
            self.stop = "event limit reached"
        elif "ViewOfSection" in call[0] and time.monotonic() > self._deadline:  # what is in a section takes time to map
            self.stop = "time limit reached"

    def load_context(self, address: int) -> Dict[str, int]:
        """Registers in a CONTEXT structure, {} if it cannot be read."""
        data = self.read(address, 0x2A0)
        if not data:
            return {}
        order = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15 rip".split()
        regs = dict(zip(order, struct.unpack_from("<17Q", data, 0x78)))
        regs["eflags"] = struct.unpack_from("<I", data, 0x44)[0] & 0xCD5 | 0x202
        if struct.unpack_from("<I", data, 0x30)[0] & 8:  # CONTEXT_FLOATING_POINT
            regs["mxcsr"] = struct.unpack_from("<I", data, 0x34)[0] & 0xFFFF
            regs.update({f"ymm{i}": int.from_bytes(data[0x1A0 + 16 * i :][:16], "little") for i in range(16)})
        return regs

    def function_at(self, address: int) -> str:
        """Name of an exported function, else module and offset."""
        zone = self.zone(address)
        name = self.process.export_at(zone, address) if isinstance(zone, Module) else ""
        return f"{zone.name}!{name}" if name else self.source.describe(address)

    # --- main loop ----------------------------------------------------------------------

    def run(self, choice: Optional[str] = None) -> "Engine":
        """Run until the trace ends.  ``choice`` answers the call the state is stopped at."""
        if self.low:
            self.low = False
            self._enter_user_mode(CODE32, self.reg("rip"))
        if self.stop:  # not even its memory fits, so it cannot know what the call is about
            choice = None
        call = self._lookup(self.reg("rip"), choice) if choice else None
        if call:
            self._answer_lookup(call)
        elif choice:
            self._call(choice)
        while not self.stop:
            self._reset()
            error = ""
            try:
                self.uc.emu_start(self.reg("rip"), SENTINEL)
            except unicorn.UcError as exception:
                if exception.errno == unicorn.UC_ERR_INSN_INVALID and self._read_processor():
                    continue
                error = str(exception)
            if self.stop:
                break
            call = self._lookup(self.reg("rip"))
            if call:
                self._answer_lookup(call)
            elif self.reg("rip") in self.world.stand_ins:
                self._answer_stand_in(self.reg("rip"))
            elif error and self.reg("rip") == SENTINEL32 and self.source.wow64:
                self.stop = "thread function returned"
            elif self._exception or error:
                reason = self._exception or self._fault or error
                self.stop = self._skip_call(reason) or self.stop
            elif self._next is not None:
                self.set_reg("rip", self._next)
                if self._spun:
                    self._skip_wait()
            elif self._trap:
                self._call()
            elif self.reg("rip") == SENTINEL:
                self.stop = "thread function returned"
            else:
                self.stop = f"halted at {self.source.describe(self.reg('rip'))}"
        self.events.append(Event("stop", self.stop))
        for base in self.world.allocations:
            self.keep_allocation(base)
        self.keep_revived(0, 1 << 64)
        return self

    def keep_revived(self, start: int, end: int) -> None:
        """Save memory that was there before and became executable during the trace."""
        revived = [p for p, flags in self.world.protections.items() if flags & 0xF0 and start <= p < end and p in self._mapped]
        self.keep_code(sorted(p for p in revived if not self._allocation(p) and self.zone(p) is UNBACKED))

    def keep_allocation(self, base: int) -> None:
        size, _ = self.world.allocations[base]
        pages = sorted(self.touched(base, size))
        sent = self.world.shared[base][0].runs if base in self.world.shared else None  # as code in another process
        if any(self.protection(p) & 0xF0 for p in pages):
            self.keep_code(pages)
        elif sent is not None:
            self.keep_code(pages, sent)

    def keep_code(self, pages: List[int], known: bytes = b"") -> None:
        """Save new executable memory: this is where unpacked code ends up.  Not what is ``known`` already."""
        for index, page in enumerate(pages):
            if index and pages[index - 1] == page - PAGE:
                continue  # part of the run that is already saved
            data = b""
            while page in self._mapped:
                data += self.read(page, PAGE)
                page += PAGE
            if data.strip(b"\0") and data.rstrip(b"\0") not in known:
                self.artifacts.append(Artifact("code", f"{pages[index]:#x}", data.rstrip(b"\0")))


class Probe(Engine):
    """A copy of a trace, to find out what time a loop that polls the clock is waiting for.

    At first its clock stands still.  If the thread comes back with the same registers and memory, it only waits.  Then
    the clock advances a little in every round, until the thread runs code outside of the loop.
    """

    def __init__(self, trace: Engine, seconds: float):
        # Blocks between two visits of the place.  With more, SPINS visits do not fit into the usual budget
        super().__init__(trace.process, trace.snapshot(), Limits(blocks=10_000, seconds=seconds), explore=False)
        self._zone, self._place = trace._zone, trace.reg("rip")
        # The trace goes on with a new block, so this is exactly what it will read
        self._first, self._since = self.blocks + 1, self.world.elapsed
        self._before: Optional[State] = None
        self._visits, self._patience = 0, 1  # since then, and how many before it is replaced
        self._round = 0  # visits until the thread is back: a loop can read the clock here more than once
        self._loop: set = set()  # basic blocks in between

    def passed(self) -> int:
        return self.world.elapsed - self._since

    def ticks(self) -> int:
        return self.clock() * 300 + self._first * 20

    def _on_block(self, uc, address, size, _):
        # The first step belongs to the loop: some code goes another way when the clock did not move at all
        if self._round and self.passed() > 1 and address not in self._loop:
            return self._halt(LEFT)
        self._loop.add(address)
        super()._on_block(uc, address, size, _)

    def _spins(self, address: int) -> bool:
        if address != self._place:
            return False
        self._block_limit = self.blocks + self.limits.blocks
        self._visits += 1
        if not self._round and self._is_back():
            self._round = self._visits
        if self._round:
            if self._visits % self._round == 0:
                self._go_ahead()
        elif self._patience > 8:
            self._halt("does more than wait")
        elif self._visits == self._patience:
            self._before, self._loop, self._visits, self._patience = self.snapshot(), set(), 0, 2 * self._patience
        return False

    def _is_back(self) -> bool:
        before = self._before
        return bool(before) and all(self.reg(r) == v for r, v in before.regs.items()) and self.changed_pages() == before.pages

    def _go_ahead(self) -> None:
        """Advance by 1/32 of the time that has passed, about 800 rounds for a day.

        Some loops wait until the lower half of the clock wraps to 0, so never jump over that.
        """
        step = self.passed() // 32 + 1
        over = (self.ticks() + 300 * step & 0xFFFFFFFF) // 300
        self.advance_clock(step - over if over < step else step)
        if self.passed() > DAY:
            self._halt("waits for something else")
