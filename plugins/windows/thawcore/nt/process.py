# Copyright 2026 ac&L11. Licensed under the Volatility Software License 1.0,
# available at https://www.volatilityfoundation.org/license/vsl-v1.0
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.

"""Processes and threads."""

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple, Union

from unicorn import x86_const as ux

from ..source import PAGE, ZERO, Opened, Process, Source, ThreadFacts
from .base import (
    ACCESS_DENIED, ACCESS_VIOLATION, ASSUMED, FORCED, IMAGE, INFO_LENGTH_MISMATCH, INVALID_CID, INVALID_PARAMETER, MAX_SIZE,
    NOT_IMPLEMENTED, PENDING, PORT_NOT_SET, SELF_PROCESS, SELF_THREAD, SUCCESS, SYNTHETIC_HANDLE, TYPE_MISMATCH, UNMODELLED,
    UNSUCCESSFUL, USER_LIMIT, Answer, Call, Signal, World, acknowledge, bad_handle, granted, lost, mapped,
)  # fmt: skip
from .memory import reserve

DATATYPE_MISALIGNMENT = 0x80000002
SUSPEND_COUNT_EXCEEDED, THREAD_IS_TERMINATING = 0xC000004A, 0xC000004B
QUERY_INFORMATION, QUERY_LIMITED_INFORMATION = 0x40, 0x800  # rights of a thread handle
LAST_THREAD, LOW_REGISTERS, SUSPEND_COUNT = 12, 29, 35
# Classes of NtQueryInformationThread: what they tell, in how many bytes, and what the handle has to allow
THREAD_CLASSES = {
    0: ("basic information", 48, QUERY_LIMITED_INFORMATION), LAST_THREAD: ("last thread", 4, 0),
    16: ("pending I/O", 4, QUERY_INFORMATION), 17: ("hidden from debugger", 1, QUERY_INFORMATION),
    24: ("page priority", 4, QUERY_LIMITED_INFORMATION), SUSPEND_COUNT: ("suspend count", 4, QUERY_LIMITED_INFORMATION),
    42: ("dynamic code policy", 4, QUERY_LIMITED_INFORMATION), LOW_REGISTERS: ("registers of 32-bit code", 0x2CC, 8),
}  # fmt: skip
# Classes of NtQueryInformationProcess that are answered for any process of the image, and the rights that allow each
PROCESS_CLASSES = {0: (48, "basic information"), 26: (8, "32-bit PEB")}
QUERY_RIGHTS = (0x1000, 0x400, 0x28)
DRIVES = 23  # another class: the drive letters
TERMINATE, CREATE_THREAD = 1, 2  # rights of a process handle
FIRST_TID = 0x100000  # for threads that the trace makes: higher than any ID in an image, so that they are not mixed up
CLIENT_ID, TEB_ADDRESS = 0x10003, 0x10004
# Attributes that a new thread can be given, with size and alignment: two results, a group of processors, a processor
THREAD_ATTRIBUTES = {CLIENT_ID: (16, 4), TEB_ADDRESS: (8, 4), 0x3000C: (16, 4), 0x3000E: (4, 2)}
# Classes of NtSetInformationThread that change what the basic information tells: priorities and processors
CHANGE_BASIC = {2, 3, 4, 25, 30}
TEB_REGION = 0x200000  # size of the region that Windows 10 and 11 make for the PEB and the TEBs
RUNNING = "current thread"  # the name of the thread that runs, see Call.handle
# What a handle has to allow for a change of the suspend count.  Windows adds 0x1000 to all that allow 2
SUSPEND_RIGHTS = {"NtSuspendThread": (2,), "NtAlertResumeThread": (2,), "NtResumeThread": (0x1000, 2)}
SET_CONTEXT = 0x10
CONTROL, INTEGER, SEGMENTS, FLOATING_POINT, DEBUG = 1, 2, 4, 8, 16  # bits of ContextFlags
# What each of them selects in a CONTEXT, as offset and size.  ContextFlags itself is always read and written
CONTEXT_PARTS = {
    0: ((0x30, 4),), CONTROL: ((0x38, 2), (0x42, 6), (0x98, 8), (0xF8, 8)), INTEGER: ((0x78, 32), (0xA0, 88)),
    SEGMENTS: ((0x3A, 8),), FLOATING_POINT: ((0x34, 4), (0x100, 0x1A0)), DEBUG: ((0x48, 48), (0x4B0, 32)),
}  # fmt: skip
# The same for class 29, a WOW64_CONTEXT, as start and end.  Its extended registers are what fxsave stores
EXTENDED, LOW_CONTEXT = 32, 0x1480 + 8  # TEB.TlsSlots[1]: where the thread keeps it, behind 4 bytes of flags
LOW_PARTS = {
    DEBUG: (0x04, 0x1C), FLOATING_POINT: (0x1C, 0x8C), SEGMENTS: (0x8C, 0x9C), INTEGER: (0x9C, 0xB4), CONTROL: (0xB4, 0xCC),
    EXTENDED: (0xCC, 0x2CC),
}  # fmt: skip
CONTEXT_NAMES = {1: "control", 2: "integer", 4: "segment", 8: "floating point", 16: "debug"}
CONTEXT_SIZE = 0x4D0
ENABLED = 0x355  # bits of the debug control register that a program can set
GENERAL = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15 rip".split()  # in a CONTEXT from 0x78 on
SELECTORS = (0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B)  # cs, ds, es, fs, gs and ss of a 64-bit program
Queued = Union[Tuple[int, ...], str]  # a function and its arguments, or what to say if they are not known


@dataclass
class Thread(Signal):
    """A thread that the trace did something to.  ``count`` is 1 once it has ended."""

    kind: str = "thread"
    resets: Optional[bool] = False  # once signaled, it stays so
    name: str = ""
    ours: bool = False  # the trace made it in this process
    suspended: Optional[int] = None  # how often, None if that is not known
    queued: str = ""  # the function that is to run in it at the next chance
    before: List[Queued] = field(default_factory=list)  # those that were in its queue when the image was taken
    breakpoints: Tuple[int, ...] = (0,) * 6  # debug registers 0 to 3, 6 and 7
    pid: int = 0  # of a thread that the trace made, 0 if it is not known
    tid: int = 0  # also of one that the image has a handle to
    teb: int = 0
    status: int = 0  # that it ended with, as far as the trace knows
    changed: Set[int] = field(default_factory=set)  # what NtSetInformationThread was used for, by class

    @property
    def ended(self) -> bool:
        return self.count > 0 and self.name != RUNNING  # a wait for the running one is taken to succeed as well


@dataclass
class Program(Signal):
    """A process, as something to wait for.  Made anew for each call: World.ended has what the trace did."""

    kind: str = "process"
    pid: int = 0


def _threads(c: Call) -> List[Thread]:
    return [state for state in c.world.signals.values() if isinstance(state, Thread)]


def _opened(c: Call, handle: int) -> Optional[Opened]:
    """What the image has about a handle that is not one of the trace."""
    number = handle & ~3
    return None if handle == SELF_THREAD or number in c.world.handles else c.engine.source.opened(number)


def _name(c: Call, handle: int) -> str:
    """Says which thread it is: copies of a handle and handles to one ID have the same name."""
    number, opened = handle if handle == SELF_THREAD else handle & ~3, _opened(c, handle)
    known = opened and opened.thread
    if known and (known.pid, known.teb) == (c.engine.source.pid, c.engine.reg("gs_base")):
        return RUNNING
    name = c.handle(number)
    return f"<handle {number:#x}>" if name == "thread" else name  # the handle has no name of its own


def changed_thread(c: Call, handle: int) -> Optional[Thread]:
    """The thread, None if the trace did nothing to it that would have to be remembered."""
    name, opened = _name(c, handle), _opened(c, handle)
    tid = opened.thread.tid if opened and opened.thread else 0
    state = next((state for state in _threads(c) if state.name in (name, f"tid {tid}") or tid and state.tid == tid), None)
    if state is None and opened and opened.kind == "thread" and name != RUNNING:
        # Says no more than the image, but a wait that the thread ends will change it
        ended = bool(opened.thread and opened.thread.status is not None)
        state = Thread(name=name, tid=tid, count=int(ended), exact=ended)
        _keep(c, handle, state)
    return state


def _listed(c: Call, pid: int) -> Process:
    return next((known for known in c.engine.source.processes if known.pid == pid), None) or Process(pid, 0, "")


def process_state(c: Call, handle: int) -> Optional[Signal]:
    """Whether a process has ended, for a wait.  None if the handle is not known to be one to a process."""
    pid = c.pid(handle)
    if not pid:
        return c.world.signals.get(-handle)  # the trace ended it
    ended = _listed(c, pid).ended
    return Program(count=int(ended or pid in c.world.ended), exact=ended, pid=pid)


def process_ends(c: Call, pid: int, status: Optional[int] = None) -> None:
    """Another process and its threads end now, unless they did before."""
    known = _listed(c, pid)
    if known.ended:
        return
    status = c.world.ended.setdefault(pid, known.last if status is None else status)
    for state in _threads(c):
        if pid and state.pid == pid and not state.ended:
            state.count, state.status = 1, status


def waited_for(world: World, source: Source, handle: int) -> None:
    """The trace begins with the end of a wait for this handle.  So a thread or a process that it stands for has ended."""
    number, opened = handle & ~3, source.opened(handle & ~3)
    if opened and opened.kind == "thread":
        world.signals[-number] = Thread(name=f"<handle {number:#x}>", tid=opened.thread.tid if opened.thread else 0, count=1)
    for known in source.processes:
        if opened and opened.pid and known.pid == opened.pid and not known.ended:
            world.ended[known.pid] = known.last


def _thread(c: Call, handle: int) -> Thread:
    name = _name(c, handle)
    return changed_thread(c, handle) or Thread(name=name, suspended=0 if name == RUNNING else None)


def _keep(c: Call, handle: int, state: Thread) -> None:
    """Remember what the trace did to a thread.

    The number is negative: a positive one that is not in World.handles would be a closed handle that has no copies.
    """
    c.world.signals[-(handle & ~3)] = state


def _made(c: Call, p_handle: int, name: str, ours: bool, suspended: int, **more) -> None:
    """A handle to a new thread.  Each one gets a name of its own."""
    names = {state.name for state in _threads(c)}
    if name in names:
        name += f" ({len(names) + 1})"
    _keep(c, c.new_handle(p_handle, "thread", name), Thread(name=name, ours=ours, suspended=suspended, **more))


def _refused(c: Call, handle: int, *rights: int) -> Optional[Answer]:
    """The answer if a handle is no good for a call about a thread.  Any one of the rights will do."""
    if handle == SELF_THREAD:
        return None
    if handle == SELF_PROCESS:
        return Answer(TYPE_MISMATCH, IMAGE, c.handle(handle))
    answers = [bad_handle(c, handle, right, "thread") for right in rights]
    return answers[0] if all(answers) else None


def open_process(c: Call) -> Answer:
    pid = c.u64(c.args[3])
    process = next((p for p in c.engine.source.processes if p.pid == pid), None)
    if not process:
        return Answer(INVALID_CID, IMAGE, f"pid {pid}", f"access={c.args[1]:#x}")
    value = c.new_handle(c.args[0], "process", f"pid {pid}")
    c.world.handles[value].access = granted("process", c.args[1])
    return Answer(SUCCESS, IMAGE, f"pid {pid}", f"{process.name} access={c.args[1]:#x}")


def open_thread(c: Call) -> Answer:
    pid, tid = c.u64(c.args[3]), c.u64(c.args[3] + 8)
    itself = tid and tid == c.u64(c.engine.reg("gs_base") + 0x48)  # ClientId.UniqueThread of the TEB
    made = next((state for state in _threads(c) if tid and state.tid == tid), None)
    name, detail = made.name if made else f"tid {tid}", f"pid {pid} access={c.args[1]:#x}"
    if made and pid and made.pid not in (0, pid):
        return c.assume(INVALID_CID, target=name, detail=detail)
    c.new_handle(c.args[0], "thread", RUNNING if itself else name)
    return c.assume(SUCCESS, target=name, detail=detail)


def _attributes(c: Call, address: int) -> Tuple[Dict[int, Tuple[int, int]], int]:
    """The attribute list of a new thread, as number -> (where the value is, where its size goes), and a status."""
    found: Dict[int, Tuple[int, int]] = {}
    if not address:
        return found, SUCCESS
    if lost(address):
        return found, NOT_IMPLEMENTED
    if not mapped(c, address, 8):
        return found, ACCESS_VIOLATION
    total = c.u64(address)
    if address & 3 or not 0x28 <= total <= 0x2000 or total - 8 & 0x1F:
        return found, NOT_IMPLEMENTED
    if not mapped(c, address, total):
        return found, ACCESS_VIOLATION
    for number, size, value, p_size in struct.iter_unpack("<4Q", c.read(address + 8, total - 8) or bytes(32)):
        known, alignment = THREAD_ATTRIBUTES.get(number, (0, 1))
        if not known or number in found or size != known or lost(value) or lost(p_size):
            return found, NOT_IMPLEMENTED
        if not mapped(c, value, size) or p_size and not mapped(c, p_size, 8):
            return found, ACCESS_VIOLATION
        if value & alignment - 1:
            return found, NOT_IMPLEMENTED
        found[number] = value, p_size
    return found, SUCCESS


def _new_teb(c: Call, pid: int, tid: int, ours: bool) -> int:
    """An address for the TEB of a new thread.  In another process there is only the address, no memory here.

    CreateRemoteThreadEx reads nothing from it, but leaves things there for the thread.  The TEB only says whose it
    is: it has no stack, because the thread does not run.
    """
    source = c.engine.source
    teb = reserve(c.world, 0x4000 if source.wow64 else 0x2000, 4)
    if not ours:
        del c.world.allocations[teb]
        return teb
    # NtTib.Self, ClientId, ProcessEnvironmentBlock
    c.write(teb + 0x30, struct.pack("<Q8xQQ16xQ", teb, pid, tid, source.peb))
    if source.wow64:  # the one that the 32-bit code gets to see, and the 32-bit PEB from that of the running thread
        teb32, peb32 = teb + 0x2000, c.u32(c.engine.reg("gs_base") + 0x2030)
        c.write(teb32 + 0x18, struct.pack("<I4xII8xI", teb32, pid, tid, peb32))
    return teb


def create_thread(c: Call) -> Answer:
    """The thread is only remembered: it does not run.  Its ID and the address of its TEB are made up."""
    p_handle, _, p_object, process, start, argument, flags, zero_bits, commit, limit, p_list = c.args[:11]
    if process < SELF_THREAD:
        process &= ~3
    target, ours = c.handle(process), c.is_self(process)
    detail = f"start={c.engine.source.describe(start)} arg={argument:#x}" + (" suspended" if flags & 1 else "")
    unknown = Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail)
    wrong = Answer(ACCESS_VIOLATION, IMAGE, target, detail)
    if lost(p_handle):
        return unknown
    if not mapped(c, p_handle, 8):
        return wrong
    if flags > 0x7F or zero_bits:
        return unknown
    attributes, status = _attributes(c, p_list)
    if status:
        return wrong if status == ACCESS_VIOLATION else unknown
    if max(commit, limit) > MAX_SIZE or lost(p_object):
        return unknown
    if p_object:
        if not mapped(c, p_object, 48):
            return wrong
        if struct.unpack("<I4xQQ", c.read(p_object, 24) or bytes(24)) != (48, 0, 0):  # Length, RootDirectory, ObjectName
            return unknown
    refused = None if process == SELF_PROCESS else bad_handle(c, process, CREATE_THREAD, "process")
    if refused:
        refused.detail = detail
        return refused
    source = c.engine.source
    pid = source.pid if ours else c.pid(process)
    tid = FIRST_TID + c.world.next_handle - SYNTHETIC_HANDLE
    teb = _new_teb(c, pid, tid, ours)
    results = {CLIENT_ID: struct.pack("<QQ", pid, tid), TEB_ADDRESS: struct.pack("<Q", teb)}
    for number, (value, p_size) in attributes.items():
        if number in results:
            c.write(value, results[number])
            c.put64(p_size, len(results[number]))
    named = {"pid": pid, "tid": tid, "teb": teb, "changed": {30} if 0x3000C in attributes else set()}
    _made(c, p_handle, f"thread at {start:#x}", ours, flags & 1, **named)
    return c.assume(SUCCESS, target=target, detail=detail)


def create_process(c: Call) -> Answer:
    parameters = c.args[8]
    target = c.unicode(parameters + 0x60) if parameters else ""
    detail = c.unicode(parameters + 0x70) if parameters else ""
    if not c.choice:
        return c.assume(ACCESS_DENIED, target=target, detail=detail)
    c.new_handle(c.args[0], "process", target)
    _made(c, c.args[1], f"{target} main thread", False, c.args[7] & 1)
    return c.assume(SUCCESS, target=target, detail=detail)


def terminate(c: Call) -> Answer:
    handle, status = c.args[:2]
    itself = "Thread" in c.name and _thread(c, handle).name == RUNNING  # by any handle
    ours = c.is_self(handle) or handle in (0, SELF_THREAD) or itself
    answer = c.assume(SUCCESS, target=c.handle(handle) if handle else "self", detail=f"exit={status & 0xFFFFFFFF:#x}")
    if ours:
        answer.basis = IMAGE
        answer.stop = "process exited" if "Process" in c.name else "thread exited"
    elif "Thread" in c.name and not bad_handle(c, handle, 0, "thread"):
        state = _thread(c, handle)
        if not state.ended:  # else it is too late for that
            state.count, state.status = 1, status & 0xFFFFFFFF
        _keep(c, handle, state)
    elif "Process" in c.name:
        refused = bad_handle(c, handle, TERMINATE, "process")
        if refused:
            refused.detail = answer.detail
            return refused
        c.world.signals[-(handle & ~3)] = Signal("process", count=1, resets=False)
        process_ends(c, c.pid(handle), status & 0xFFFFFFFF)
    return answer


def _asked_process(c: Call) -> Tuple[Answer, Optional[Source]]:
    """The answer to classes 0 and 26 without its value, and what the image has about the process.  Changes nothing."""
    process, kind, buffer, length, p_length = c.args[:5]
    ours = c.is_self(process)
    target, (size, detail) = "self" if ours else c.handle(process), PROCESS_CLASSES[kind]
    if length and buffer & 3:
        return Answer(DATATYPE_MISALIGNMENT, IMAGE, target, detail), None
    if p_length and not mapped(c, p_length, 4):
        return Answer(ACCESS_VIOLATION, IMAGE, target, detail), None
    if not kind and length == 64:  # with flags that are not known
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail), None
    if length != size:
        return Answer(INFO_LENGTH_MISMATCH, IMAGE, target, detail), None
    refused = [bad_handle(c, process, right, "process") for right in QUERY_RIGHTS if process != SELF_PROCESS]
    if refused and all(refused):
        return refused[0], None
    pid = c.engine.source.pid if ours else c.pid(process)
    source, unknown = c.engine.source if ours else c.engine.source.other(pid), not kind and _listed(c, pid).status is None
    if not source or unknown or kind and source.wow64 and not source.peb32:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail), None
    if not mapped(c, buffer, size):
        return Answer(ACCESS_VIOLATION, IMAGE, target, detail), None
    return Answer(SUCCESS, IMAGE, target, detail), source


def _process_facts(c: Call) -> Answer:
    (_, kind, buffer, length, p_length), (reply, source) = c.args[:5], _asked_process(c)
    if not source:
        return reply
    if c.choice:
        process_ends(c, source.pid)
    known, others = _listed(c, source.pid), source is not c.engine.source
    ended = {0, source.pid} & c.world.ended.keys() if others else ()  # 0: one that is not known, maybe this one
    status = c.world.ended[source.pid] if source.pid in ended else known.status
    if others and not kind:
        gone = known.ended or source.pid in ended
        reply.detail += ": has not ended" if status == PENDING and not gone else f": {'ended' if gone else 'about to end'} with {status:#x}"
    basic = struct.pack("<QQQQQQ", status or 0, source.peb, source.affinity, known.priority, source.pid, source.ppid)
    c.write(buffer, struct.pack("<Q", source.peb32) if kind else basic)
    c.put32(p_length, length)
    return c.assume(SUCCESS, target=reply.target, detail=reply.detail) if ended else reply


# source: ntoskrnl.exe 19041 and 26100 (NtQueryInformationProcess, ObQueryDeviceMapInformation)
def _drives(c: Call) -> Answer:
    """Which drive letters there are, and what kind of drive each of them is."""
    process, _, buffer, length, p_length = c.args[:5]
    target, detail = "self" if c.is_self(process) else c.handle(process), "drive letters"
    if length and buffer & 3:
        return Answer(DATATYPE_MISALIGNMENT, IMAGE, target, detail)
    if p_length and not mapped(c, p_length, 4):
        return Answer(ACCESS_VIOLATION, IMAGE, target, detail)
    if length not in (36, 48):
        return Answer(INFO_LENGTH_MISMATCH, IMAGE, target, detail)
    if not mapped(c, buffer, length):  # the longer one has flags behind the answer
        return Answer(ACCESS_VIOLATION, IMAGE, target, detail)
    flags = c.u32(buffer + 40) if length == 48 else 0
    if flags & ~1:
        return Answer(INVALID_PARAMETER, IMAGE, target, detail)
    refused = None if process == SELF_PROCESS else bad_handle(c, process, 0x400, "process")
    if refused:
        return refused
    if not c.is_self(process) and c.pid(process):
        return Answer(INVALID_PARAMETER, IMAGE, target, detail)
    known = c.engine.source.drives() if c.is_self(process) else None
    if not known or flags:  # only the letters that not all processes have
        return Answer(NOT_IMPLEMENTED, UNMODELLED, target, detail)
    c.write(buffer, struct.pack("<I32s", *known[:2]))
    c.put32(p_length, length)
    detail += ": " + (" ".join(f"{chr(65 + i)}:" for i in range(26) if known[0] >> i & 1) or "none")
    # GetDriveType asks this for each letter, and which one it wants cannot be seen here: asking again is not yet a loop
    return Answer(SUCCESS, IMAGE, target, detail, position=len(c.engine.events))


def query_process(c: Call) -> Answer:
    process, kind, buffer = c.args[:3]
    if kind in PROCESS_CLASSES:
        return _process_facts(c)
    if kind == DRIVES:
        return _drives(c)
    names = {7: "debug port", 0x1E: "debug object", 0x1F: "debug flags"}
    if kind in names and c.is_self(process):
        found = bool(c.choice)
        if kind == 0x1E and not found:
            return c.assume(PORT_NOT_SET, target="self", detail=names[kind])
        value = {7: SELF_PROCESS if found else 0, 0x1E: SYNTHETIC_HANDLE, 0x1F: 0 if found else 1}[kind]
        c.write(buffer, struct.pack("<Q", value)[: 4 if kind == 0x1F else 8])
        return c.assume(SUCCESS, target="self", detail=names[kind])
    return Answer(NOT_IMPLEMENTED, UNMODELLED, c.handle(process), f"class={kind}")


# Not a system call.  Where the TEBs are was checked on images of builds 19041 and 26100
def _others(c: Call) -> Tuple[Optional[bool], str]:
    """Whether the process has a thread besides the running one, None if that is not known, and the basis.

    Windows 10 and 11 keep the PEB and the TEBs in one region with nothing else, and a TEB goes when its thread ends.
    """
    source, teb = c.engine.source, c.engine.reg("gs_base") & ~(PAGE - 1)
    followed = _threads(c)
    region, others = source.region_at(source.peb), any(state.ours and not state.ended for state in followed)
    if region and region.end - region.start <= TEB_REGION:
        own = {teb + PAGE * i for i in range(4 if source.wow64 else 2)}  # at most: with WoW64 it is 3 on Windows 10
        own |= {source.peb + PAGE * i for i in range(2 if source.wow64 else 1)}
        for page in range(region.start, region.end, PAGE):
            data, state = source.page(page)
            # NtTib.Self, ClientId.UniqueProcess, ProcessEnvironmentBlock
            if data and page != teb and struct.unpack_from("<Q8xQ24xQ", data, 0x30) == (page, source.pid, source.peb):
                return True, ASSUMED if any(state.ended and not state.exact for state in followed) else IMAGE
            others |= state != ZERO and page not in own  # the rest of a TEB, or one that is not in the image
        if region.start <= teb < region.end:
            return others, ASSUMED
    return others or None, ASSUMED  # older versions keep each TEB in a place of its own


def _asked(c: Call) -> Tuple[Answer, Optional[ThreadFacts]]:
    """The answer without its value, and what the image has about the thread.  Changes nothing.
    """
    handle, kind, buffer, length, p_length = c.args[:5]
    target, (name, size, right) = c.handle(handle), THREAD_CLASSES.get(kind, (f"class={kind}", 0, 0))
    unknown = Answer(NOT_IMPLEMENTED, UNMODELLED, target, name)
    alignment = 8 if kind == 0x26 else 4 if kind == 0x31 or length >= 4 else 1
    if lost(buffer) or lost(p_length):
        return unknown, None
    if length and buffer & alignment - 1:
        return Answer(DATATYPE_MISALIGNMENT, IMAGE, target, name), None
    if not size:
        return unknown, None
    if p_length and not mapped(c, p_length, 4):
        return Answer(ACCESS_VIOLATION, IMAGE, target, name), None
    if length != size:
        return Answer(INFO_LENGTH_MISMATCH, IMAGE, target, name), None
    basis, opened = IMAGE, None
    if kind != LAST_THREAD and handle != SELF_THREAD:
        other = right if kind == LOW_REGISTERS else QUERY_INFORMATION  # that one allows all classes but this
        refused, opened = _refused(c, handle, right, other), _opened(c, handle)
        if refused:
            return refused, None
        if opened and (opened.kind != "thread" or not opened.access & (right | other)):
            return Answer(TYPE_MISMATCH if opened.kind != "thread" else ACCESS_DENIED, IMAGE, target, name), None
        basis = IMAGE if opened else ASSUMED  # what the handle stands for, or what it allows, may not be known
    if not mapped(c, buffer, size):
        return Answer(ACCESS_VIOLATION, basis, target, name), None
    if p_length and buffer - 4 < p_length < buffer + size:
        return unknown, None  # both results go to the same place
    source, itself = c.engine.source, kind != LAST_THREAD and _name(c, handle) == RUNNING
    known = source.own_thread(c.engine.reg("gs_base")) if itself else opened and opened.thread
    if known and known.pid != source.pid and {0, known.pid} & c.world.ended.keys():
        known = None  # its process has ended since, or one that is not known
    if kind == 0:
        made, processors = changed_thread(c, handle), min(c.u32(source.peb + 0xB8), 64)  # NumberOfProcessors
        if made and made.pid and processors:  # the trace made it, on all processors and with the priority of its process
            priority = next((process.priority for process in source.processes if process.pid == made.pid), 8)
            known = ThreadFacts(made.pid, made.tid, made.teb, None, (1 << processors) - 1, priority, 0, {})
    return Answer(SUCCESS, basis, target, name), known


def _low_floats(c: Call) -> Tuple[bytes, bytes]:
    """The floating-point registers for the two places that a WOW64_CONTEXT has for them, up to xmm7."""
    read, run = c.engine.uc.reg_read, c.engine
    control, status, tags = run.reg("fpcw"), read(ux.UC_X86_REG_FPSW), read(ux.UC_X86_REG_FPTAG)
    stack = [struct.pack("<QH", *read(ux.UC_X86_REG_FP0 + ((status >> 11) + i & 7))) for i in range(8)]
    used = sum(1 << i for i in range(8) if tags >> 2 * i & 3 != 3)
    extended = struct.pack("<HHB19xII", control, status, used, run.reg("mxcsr"), 0xFFFF) + b"".join(one + bytes(6) for one in stack)
    # A system call clears xmm0 to xmm5
    vectors = bytes(96) + b"".join((run.reg(f"ymm{i}") & (1 << 128) - 1).to_bytes(16, "little") for i in (6, 7))
    return struct.pack("<3I16x", control, status, tags) + b"".join(stack) + bytes(4), extended + vectors


# source: ntoskrnl.exe 26100 (PspWow64SetContextThread, PspWow64GetContextThread)
def _low_registers(c: Call) -> Answer:
    """The running thread saves or reads the registers of its 32-bit code, which are in its own memory.

    wow64cpu.dll keeps only some of them there during a system call.  The kernel adds the others and sets a flag, so that
    all of them count when the thread goes back to 32-bit code.
    """
    stores, buffer, (name, size, _) = c.name == "NtSetInformationThread", c.args[2], THREAD_CLASSES[LOW_REGISTERS]
    if stores and c.args[3] and buffer & 3:
        return Answer(DATATYPE_MISALIGNMENT, IMAGE, RUNNING, name)
    if c.args[3] != size:
        return Answer(INFO_LENGTH_MISMATCH, IMAGE, RUNNING, name)
    if not c.engine.source.wow64:
        return Answer(INVALID_PARAMETER, IMAGE, RUNNING, name)
    if not mapped(c, buffer, size):
        return Answer(ACCESS_VIOLATION, IMAGE, RUNNING, name)
    place = c.u64(c.engine.reg("gs_base") + LOW_CONTEXT)
    given, kept = c.read(buffer, size), c.read(place, 4 + size)
    if not given or not kept:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, RUNNING, name)
    flags, low = given[0], bytearray(kept[4:])
    if not kept[0] & 1:
        low[0x1C:0x8C], low[0xCC:0x1EC] = _low_floats(c)
    source, target = (given, low) if stores else (low, bytearray(given))
    for start, end in (part for bit, part in LOW_PARTS.items() if flags & bit):
        target[start:end] = source[start:end]
    c.write(place, bytes([kept[0] | 1]) + kept[1:4] + low)
    if stores:
        return Answer(SUCCESS, IMAGE, RUNNING, name)
    if c.choice:
        struct.pack_into("<6I", target, 4, struct.unpack_from("<I", low, 0xB8)[0], 0, 0, 0, 0, 1)
    c.write(buffer, bytes(target))
    c.put32(c.args[4], size)
    # The image does not have all of the others, and the upper halves of the ymm registers (64) stay as the caller had them
    sure = not flags & ~(CONTROL | INTEGER | SEGMENTS)
    return Answer(SUCCESS, IMAGE, RUNNING, name) if sure else c.assume(SUCCESS, target=RUNNING, detail=name)


def query_thread(c: Call) -> Answer:
    (handle, kind, buffer, size, p_length), (reply, known) = c.args[:5], _asked(c)
    if reply.status:
        return reply
    state, unknown = _thread(c, handle), Answer(NOT_IMPLEMENTED, UNMODELLED, reply.target, reply.detail)
    if kind == LAST_THREAD:
        others, reply.basis = _others(c)
        if others is None:
            return unknown
        value = int(not others)
    elif kind == LOW_REGISTERS:
        return _low_registers(c) if state.name == RUNNING else unknown
    elif kind == SUSPEND_COUNT and state.suspended is not None:
        value, reply.basis = state.suspended, IMAGE if handle == SELF_THREAD else ASSUMED
    elif known is None or state.changed & (CHANGE_BASIC if kind == 0 else {kind}):
        return unknown
    elif kind == 0:
        return _basic(c, reply, known, state)
    elif kind in known.values:
        value = known.values[kind]
    else:
        return unknown
    c.write(buffer, value.to_bytes(size, "little"))
    c.put32(p_length, size)
    reply.detail += f": {value}"
    return reply


def _basic(c: Call, reply: Answer, known: ThreadFacts, state: Thread) -> Answer:
    """THREAD_BASIC_INFORMATION.  A thread that ended during the trace did so with 0, unless the trace ended it."""
    if c.choice:
        state.count, state.status = 1, 0
        _keep(c, c.args[0], state)
    status, teb = known.status, known.teb
    if state.ended and status is None:
        status, teb, reply.basis = state.status, 0, FORCED if c.choice else ASSUMED
    data = PENDING if status is None else status, teb, known.pid, known.tid, known.affinity, known.priority, known.base
    c.write(c.args[2], struct.pack("<I4x4Q2i", *data))
    c.put32(c.args[4], c.args[3])
    reply.detail += f": thread {known.tid} of process {known.pid} " + ("has not ended" if status is None else f"ended with {status:#x}")
    return reply


def set_thread(c: Call) -> Answer:
    handle, kind = c.args[:2]
    state = _thread(c, handle)
    if kind == LOW_REGISTERS and state.name == RUNNING:
        return _refused(c, handle, SET_CONTEXT) or _low_registers(c)
    state.changed.add(kind)
    _keep(c, handle, state)
    detail = "hide from debugger" if kind == 0x11 else f"class={kind}"
    return c.assume(SUCCESS, target=c.handle(handle), detail=detail)


def _suspension(c: Call) -> Tuple[Thread, Optional[Answer]]:
    """The thread, and the answer if its suspend count stays as it is.  Changes nothing."""
    handle, p_previous = c.args[:2]
    state = _thread(c, handle)
    if lost(p_previous):
        return state, Answer(NOT_IMPLEMENTED, UNMODELLED, state.name)
    if p_previous and not mapped(c, p_previous, 4):
        return state, Answer(ACCESS_VIOLATION, IMAGE, state.name, f"count to {p_previous:#x}")
    refused = _refused(c, handle, *SUSPEND_RIGHTS[c.name])
    if not refused and c.name == "NtSuspendThread":
        if state.ended:
            refused = c.assume(THREAD_IS_TERMINATING, target=state.name)
        elif state.suspended == 127:
            refused = c.assume(SUSPEND_COUNT_EXCEEDED, target=state.name)
    return state, refused


def change_suspension(c: Call) -> Answer:
    """How often a thread was suspended before is only known for the one that runs and for those that the trace made."""
    (state, refused), (handle, p_previous) = _suspension(c), c.args[:2]
    if refused:
        if refused.status == THREAD_IS_TERMINATING:
            c.put32(p_previous, 0)
        return refused
    suspends, before = c.name == "NtSuspendThread", state.suspended
    if before is None and c.choice:
        before = int(not suspends)
    if before is None:
        detail = "suspend count is not known"
        if p_previous:
            return Answer(NOT_IMPLEMENTED, UNMODELLED, state.name, detail)
        return c.assume(SUCCESS, target=state.name, detail=detail)
    c.put32(p_previous, before)
    if state.name == RUNNING:
        if suspends:
            return c.assume(SUCCESS, target=RUNNING, detail="until another thread resumes it")
        return Answer(SUCCESS, IMAGE if handle == SELF_THREAD else ASSUMED, RUNNING, "was not suspended")
    state.suspended = before + 1 if suspends else max(before - 1, 0)
    _keep(c, handle, state)
    return c.assume(SUCCESS, target=state.name, detail=f"suspend count {before} -> {state.suspended}")


def _context(c: Call) -> Tuple[Thread, int, List[Tuple[int, int]], Optional[Answer]]:
    """The thread, ContextFlags, what they select, and the answer if no register is read or set.  Changes nothing."""
    handle, address = c.args[:2]
    state, sets, detail = _thread(c, handle), c.name == "NtSetContextThread", f"context={address:#x}"
    wrong = Answer(ACCESS_VIOLATION, IMAGE if handle == SELF_THREAD else ASSUMED, state.name, detail)
    unknown = Answer(NOT_IMPLEMENTED, UNMODELLED, state.name, detail)
    refused = _refused(c, handle, 0)
    if refused or lost(address):
        return state, 0, [], refused or unknown
    if not mapped(c, address + 0x30, 4):
        return state, 0, [], wrong
    data = c.read(address + 0x30, 4)
    flags = struct.unpack("<I", data)[0] if data else 0xFFFFFFFF  # not in the image, so nothing can be said
    # Extended registers, another processor and, for a new context, the state of an exception
    if flags & 0xC0 or flags & 0xFF0000 not in (0, 0x100000) or sets and flags & 0xF8000000:
        return state, 0, [], unknown
    flags = flags & 0xF810001F | 0x100000
    parts = [part for bit, some in CONTEXT_PARTS.items() if flags & bit == bit for part in some]
    if not all(mapped(c, address + offset, size) for offset, size in parts):
        refused = wrong if sets else unknown  # the kernel writes one part after the other
    elif state.ended:
        refused = c.assume(UNSUCCESSFUL, target=state.name)
    return state, flags, parts, refused


def _shown(c: Call, regs: Dict[str, int]) -> str:
    """Where a context goes to, and with what."""
    names = [name for name in ("rip", "rcx", "rdx", "r8", "r9") if name in regs]
    return " ".join(f"{name}={c.engine.function_at(regs[name])}" for name in names)


def get_context(c: Call) -> Answer:
    """The registers of other threads are in kernel memory, so only those of the running one are given."""
    (state, flags, parts, refused), run = _context(c), c.engine
    if refused:
        return refused
    asked = (", ".join(name for bit, name in CONTEXT_NAMES.items() if flags & bit) or "no") + " registers"
    if state.name != RUNNING:
        if c.choice:
            return c.assume(SUCCESS, target=state.name, detail=f"{asked}: not known, the memory stays as it is")
        return Answer(NOT_IMPLEMENTED, UNMODELLED, state.name, f"{asked}: not known")
    data = bytearray(CONTEXT_SIZE)
    after, eflags, mxcsr = run.reg("rip"), run.reg("eflags"), run.reg("mxcsr")
    exception = 0x90000000 if flags >> 30 & 1 else 0  # it is in a system call
    struct.pack_into("<II6HI", data, 0x30, flags & 0x67FFFFFF | exception, mxcsr, *SELECTORS, eflags)
    breakpoints = (after, 0, 0, 0, 0, 1) if c.choice else state.breakpoints
    if breakpoints[5] & ENABLED:  # else the kernel hides them
        struct.pack_into("<6Q", data, 0x48, *breakpoints)
    values = {name: run.reg(name) for name in GENERAL}
    values.update(rcx=after, r11=eflags)  # as the syscall instruction leaves them
    struct.pack_into("<17Q", data, 0x78, *values.values())
    struct.pack_into("<H22xII", data, 0x100, run.reg("fpcw"), mxcsr, 0xFFFF)
    data[0x1A0:0x2A0] = b"".join((run.reg(f"ymm{i}") & (1 << 128) - 1).to_bytes(16, "little") for i in range(16))
    for offset, size in parts:
        c.write(c.args[1] + offset, bytes(data[offset : offset + size]))
    # The kernel does not keep all of the others when a thread asks for its own
    sure = c.args[0] == SELF_THREAD and not flags & (INTEGER | FLOATING_POINT | DEBUG)
    return Answer(SUCCESS, IMAGE, RUNNING, asked) if sure else c.assume(SUCCESS, target=RUNNING, detail=asked)


def set_context(c: Call) -> Answer:
    """Other threads do not run here, so for them this only tells what they would do."""
    (state, flags, parts, refused), run, data = _context(c), c.engine, bytearray(CONTEXT_SIZE)
    if refused:
        return refused
    struct.pack_into("<6H", data, 0x38, *SELECTORS)
    for offset, size in parts:
        part = c.read(c.args[1] + offset, size)
        if part is None:
            return Answer(NOT_IMPLEMENTED, UNMODELLED, state.name, f"context={c.args[1]:#x}")  # not in the image
        data[offset : offset + size] = part
    regs = dict(zip(GENERAL, struct.unpack_from("<17Q", data, 0x78)))
    regs = {name: value for name, value in regs.items() if flags & (CONTROL if name in ("rip", "rsp") else INTEGER)}
    *places, _, control = struct.unpack_from("<6Q", data, 0x48)
    places = [at if at < USER_LIMIT else 0 for at in places]
    active = [f"breakpoint={run.function_at(at)}" for index, at in enumerate(places) if control >> 2 * index & 1]
    detail = " ".join(filter(None, (_shown(c, regs), *active)))
    mxcsr, *selectors, eflags = struct.unpack_from("<I6HI", data, 0x34)
    outside = max(regs.get("rip", 0), regs.get("rsp", 0)) >= USER_LIMIT
    if state.name == RUNNING and (tuple(selectors) != SELECTORS or outside or mxcsr > 0xFFFF or any(data[0x4B0:])):
        return Answer(NOT_IMPLEMENTED, UNMODELLED, RUNNING, detail)
    if flags & DEBUG:
        state.breakpoints = (*places, 0, control & 0xFFFF0000 | control & ENABLED)
        _keep(c, c.args[0], state)
    if state.name != RUNNING:
        return c.assume(SUCCESS, target=state.name, detail=detail)
    if flags & CONTROL:
        regs["eflags"] = eflags & 0x250FD5 | 0x202
    if flags & FLOATING_POINT:
        regs.update(mxcsr=mxcsr, fpcw=struct.unpack_from("<H", data, 0x100)[0])
        for index in range(16):  # Engine.set_reg only keeps 64 bits
            value = int.from_bytes(data[0x1A0 + 16 * index :][:16], "little")
            run.uc.reg_write(ux.UC_X86_REG_XMM0 + index, value)
    if regs:  # what the context leaves out is as after any other call
        regs = {"rax": SUCCESS, "rcx": run.reg("rip"), "r11": run.reg("eflags"), **regs}
    return c.assume(SUCCESS, target=RUNNING, detail=detail, registers=regs)


def shown_apc(c: Call, routine: int, *values: int) -> str:
    """The function that is to run in a thread, and with what.  By way of NtContinue it can be any function."""
    name = c.engine.function_at(routine)
    detail = f"{name}({', '.join(map(c.engine.function_at, values))})"
    if name.endswith(("!NtContinue", "!ZwContinue")) and routine >> 32:  # the CONTEXT of a 32-bit program is another one
        detail = f"{detail} {_shown(c, c.engine.load_context(values[0]))}".rstrip()
    return detail


def queue_apc(c: Call) -> Answer:
    """Tells what is to run where.  It does not run here."""
    handle, given = c.args[0], list(c.args[1:])
    reserve = flags = 0
    if c.name == "NtQueueApcThreadEx":
        reserve = given.pop(0)
        if reserve == 1:
            reserve, flags = 0, 1
    elif c.name == "NtQueueApcThreadEx2":
        reserve, flags = given.pop(0), given.pop(0)
    state, detail = _thread(c, handle), shown_apc(c, *given[:4])
    if flags & 1:
        detail += " at once"
    if flags & 0xFFFEFFFE or flags & 1 and reserve:
        return Answer(INVALID_PARAMETER, IMAGE, state.name, detail)
    refused = _refused(c, handle, SET_CONTEXT)
    if refused:
        return refused
    if reserve or flags:
        return Answer(NOT_IMPLEMENTED, UNMODELLED, state.name, detail)
    if state.ended:
        return c.assume(UNSUCCESSFUL, target=state.name, detail=detail)
    if state.name == RUNNING:
        state.queued = state.queued or detail
        _keep(c, handle, state)
    return c.assume(SUCCESS, target=state.name, detail=detail)


def queued_before(world: World, functions: List[Queued]) -> None:
    """The trace begins with these functions in the queue of its thread."""
    if functions:
        world.signals[-(SELF_THREAD & ~3)] = Thread(name=RUNNING, suspended=0, before=functions)


def pending_apc(c: Call) -> Optional[Answer]:
    """The answer to a call at which the thread would run what is in its queue."""
    state = _thread(c, SELF_THREAD)
    queued = "; ".join(one if isinstance(one, str) else shown_apc(c, *one) for one in state.before) or state.queued
    return Answer(NOT_IMPLEMENTED, UNMODELLED, RUNNING, f"would run {queued}") if queued else None


def test_alert(c: Call) -> Answer:
    return pending_apc(c) or acknowledge(c)


def blocked(c: Call) -> Answer:
    return Answer(SUCCESS, IMAGE, stop="thread waits for another thread")


def resume_context(c: Call) -> Answer:
    """NtContinue replaces all registers; hidden timers use it to call any function."""
    regs = c.engine.load_context(c.args[0])
    if not regs:
        return Answer(0xC000000D, IMAGE)
    shown = ", ".join(f"{regs[name]:#x}" for name in ("rcx", "rdx", "r8", "r9"))
    return Answer(SUCCESS, IMAGE, c.engine.function_at(regs["rip"]), f"with {shown}", registers=regs)


HANDLERS = {
    "NtOpenProcess": open_process, "NtOpenThread": open_thread, "NtCreateThreadEx": create_thread,
    "NtCreateUserProcess": create_process, "NtTerminateProcess": terminate, "NtTerminateThread": terminate,
    "NtQueryInformationProcess": query_process, "NtSetInformationProcess": acknowledge,
    "NtQueryInformationThread": query_thread, "NtSetInformationThread": set_thread,
    "NtSuspendThread": change_suspension, "NtResumeThread": change_suspension, "NtAlertResumeThread": change_suspension,
    "NtGetContextThread": get_context, "NtSetContextThread": set_context,
    "NtQueueApcThread": queue_apc, "NtQueueApcThreadEx": queue_apc, "NtQueueApcThreadEx2": queue_apc,
    "NtSuspendProcess": acknowledge, "NtResumeProcess": acknowledge,
    "NtWaitForAlertByThreadId": blocked, "NtTestAlert": test_alert,
    "NtContinue": resume_context, "NtContinueEx": resume_context,
}  # fmt: skip

# Arguments that are only 32 bits wide; the upper half of their register is undefined
NARROW = {
    "NtOpenProcess": (1,), "NtOpenThread": (1,), "NtCreateThreadEx": (1, 6),
    "NtTerminateProcess": (1,), "NtTerminateThread": (1,), "NtQueryInformationProcess": (1, 3),
    "NtSetInformationProcess": (1, 3), "NtQueryInformationThread": (1, 3), "NtSetInformationThread": (1, 3),
    "NtQueueApcThreadEx2": (2,),
}  # fmt: skip


def alternatives(c: Call) -> Tuple[str, ...]:
    name, args = c.name, c.args
    if name == "NtCreateUserProcess":
        return ("process starts",)
    if name == "NtQueryInformationProcess" and args[1] in (7, 0x1E, 0x1F):
        return ("debugger present",)
    if name == "NtQueryInformationProcess" and args[1] == 0:
        source = _asked_process(c)[1]
        known = _listed(c, source.pid) if source and source is not c.engine.source else None
        if known and known.status == PENDING and not known.ended and source.pid not in c.world.ended:
            return ("process has ended",)
    if name == "NtQueryInformationThread" and args[1] == 0:
        known, state = _asked(c)[1], _thread(c, args[0])
        if known and state.name != RUNNING and not (state.ended or state.changed & CHANGE_BASIC):
            return ("thread has ended",)
    if name == "NtQueryInformationThread" and args[1] == LOW_REGISTERS and not _asked(c)[0].status:
        # wow64.dll itself asks for the extended ones as well, for each exception
        if c.u32(args[2]) & (DEBUG | EXTENDED) == DEBUG and c.engine.source.wow64 and _thread(c, args[0]).name == RUNNING:
            return ("debugger present",)
    if name in SUSPEND_RIGHTS and args[1]:
        state, refused = _suspension(c)
        if not refused and state.suspended is None:
            return ("thread was running" if name == "NtSuspendThread" else "thread was suspended",)
    if name == "NtGetContextThread":
        state, flags, _, refused = _context(c)
        if not refused and state.name != RUNNING:
            return ("registers can be read",)
        own = state.breakpoints[5] & ENABLED  # the trace has set some itself
        return ("debugger present",) if not refused and flags & DEBUG and not own else ()
    return ()
