"""Questions about threads: what the image tells, and what the trace changed."""
import copy
import struct

import pytest
from fakewin import CONTEXT, INJECTED, PEB, STACK, TEB, WATCHED, FakeProcess
from test_core import trace
from test_sync import OUT, SECOND, ask, number, start
from thawcore import engine, kernel, pe
from thawcore.nt.base import Handle
from thawcore.nt.process import THREAD_CLASSES
from thawcore.source import PAGE, PRESENT, SWAPPED, Region
from unicorn import x86_const as ux

TOP = 1 << 64
SELF, THREAD = TOP - 1, TOP - 2
FIRST, END = 0x200000, 0x400000  # where this Windows keeps the PEB and the TEBs
NOTHING = 0xC0000002, "unmodelled"
LAST, SUSPENDED = 12, 35


def teb(address, pid=4320, peb=PEB, itself=None):
    """The first page of the TEB of thread 7777."""
    page = bytearray(PAGE)
    struct.pack_into("<Q8xQQ16xQ", page, 0x30, itself or address, pid, 7777, peb)
    return bytes(page)


def threads(pages=(), wow64=False, first=FIRST, end=END, own=TEB):
    """A process with these pages next to its PEB and the TEB of the thread that runs; None is a page that is not in the image."""
    source = FakeProcess(b"\xc3")
    region = source.region_at(PEB)
    region.start, region.end = first, end
    source.wow64 = wow64
    source.__post_init__()
    source._pages = {address: (data, PRESENT if data else SWAPPED) for address, data in dict(pages).items()}
    run = start(engine.Process(source))
    run.set_reg("gs_base", own)
    run.write(OUT, b"\xcc" * 16)
    return run


def about(run, kind, handle=THREAD, size=4, buffer=OUT, p_length=OUT + 8):
    """The answer: its status and basis, and the value if there is one."""
    before = run.read(OUT, 16)
    reply = ask(run, "NtQueryInformationThread", handle, kind, buffer, size, p_length)
    if reply.status:
        assert run.read(OUT, 16) == before
        return reply.status, reply.basis
    assert number(run, OUT + 8, 4) == size
    return number(run, OUT, 4), reply.basis


@pytest.mark.parametrize("pages, options, expected", [
    ({}, {}, (1, "assumed")),
    # The TEB of another thread, wherever it is in the region
    *[({at: teb(at)}, {}, (0, "image")) for at in (FIRST, PEB - 0x1000, TEB + 0x2000, END - 0x1000)],
    # The page is in use, but does not say by whom
    *[({TEB + 0x2000: page}, {}, (0, "assumed")) for page in (None, b"x" * PAGE, teb(TEB + 0x2000, 1000), teb(TEB + 0x2000, peb=TEB), teb(TEB + 0x2000, itself=TEB))],
    ({FIRST: None, END - 0x2000: teb(END - 0x2000)}, {}, (0, "image")),
    # The rest of the TEB and the PEB of the thread that asks.  Those of a 32-bit program are longer
    ({TEB: None, TEB + 0x1000: None, PEB: None}, {}, (1, "assumed")),
    *[({TEB + at: None}, {"wow64": True}, (int(at < 0x4000), "assumed")) for at in (0x1000, 0x2000, 0x3000, 0x4000)],
    ({TEB: teb(TEB)}, {}, (1, "assumed")),
    ({TEB + 0x3000: teb(TEB + 0x3000)}, {"wow64": True}, (0, "image")),  # on Windows 10 the next one starts here
    ({PEB + 0x1000: None}, {"own": END - 0x10000}, (0, "assumed")),
    ({PEB + 0x1000: None}, {"own": END - 0x10000, "wow64": True}, (1, "assumed")),
    ({PEB + 0x2000: None}, {"own": END - 0x10000, "wow64": True}, (0, "assumed")),
    ({}, {"own": TEB + 0x18}, (1, "assumed")),
    # The TEB of the thread that asks is elsewhere: there are too many for one region, or this is an older Windows
    ({TEB: teb(TEB)}, {"own": STACK}, (0, "image")),
    ({}, {"own": STACK, "first": PEB, "end": PEB + PAGE}, NOTHING),
    ({FIRST: teb(FIRST)}, {"first": FIRST - 0x1000}, NOTHING),  # no region of Windows
])  # fmt: skip
def test_whether_a_thread_is_the_last_one(pages, options, expected):
    assert about(threads(pages, **options), LAST) == expected


def test_threads_that_the_trace_makes_and_ends_count():
    make = "NtCreateThreadEx", OUT + 0x10, 0x1FFFFF, 0
    run = threads()
    ask(run, "NtOpenProcess", OUT + 0x20, 0x1FFFFF, 0, CONTEXT + 0x20)  # no such process
    run.write(CONTEXT + 0x20, struct.pack("<QQ", 1000, 0))
    ask(run, "NtOpenProcess", OUT + 0x20, 0x1FFFFF, 0, CONTEXT + 0x20)
    other = number(run, OUT + 0x20)
    assert about(run, 0, other, 48) == (0xC0000024, "image")  # allows all, but it is a process
    ask(run, *make, other, INJECTED)
    ask(run, "NtCreateEvent", OUT + 0x20, 0x1F0003, 0, 0, 0)
    assert about(run, LAST) == (1, "assumed")  # the thread is in the other process, and an event is no thread
    ask(run, *make, SELF, INJECTED)
    ask(run, "NtClose", number(run, OUT + 0x10))
    assert about(run, LAST) == (0, "assumed")  # it runs, with or without a handle
    run = threads()
    run.write(CONTEXT + 0x20, struct.pack("<QQ", 4320, 0))
    ask(run, "NtOpenProcess", OUT + 0x20, 0x1FFFFF, 0, CONTEXT + 0x20)
    ask(run, *make, number(run, OUT + 0x20), INJECTED)
    assert about(run, LAST) == (0, "assumed")  # the process opened itself

    for end in (("NtTerminateThread",), ("NtWaitForSingleObject", 0, 0)):  # a wait without a limit ends with the thread
        run = threads()
        ask(run, *make, SELF, INJECTED)
        thread = number(run, OUT + 0x10)
        assert ask(run, "NtWaitForSingleObject", thread, 0, SECOND).status == 0x102
        assert about(run, LAST) == (0, "assumed")
        ask(run, end[0], thread + 3, *end[1:])  # the two lowest bits do not count
        assert about(run, LAST) == (1, "assumed")
        before = run.clock()
        assert [ask(run, "NtWaitForSingleObject", thread, 0, SECOND).status for _ in range(2)] == [0, 0] and run.clock() == before


@pytest.mark.parametrize("low", range(4))
def test_a_copy_of_a_thread_handle_outlives_it(low):
    """A copy of a handle with one of its two lowest bits set has the number of the original."""
    run = threads()
    ask(run, "NtCreateThreadEx", OUT + 0x10, 0x1FFFFF, 0, SELF, INJECTED)
    made = number(run, OUT + 0x10)
    ask(run, "NtDuplicateObject", SELF, made + low, SELF, OUT + 0x10, 0, 0, 2)
    ask(run, "NtClose", made)
    reply = ask(run, "NtWaitForSingleObject", number(run, OUT + 0x10), 0, SECOND)
    assert (reply.status, reply.basis) == (0x102, "assumed")
    assert about(run, LAST) == (0, "assumed")


def test_ending_a_thread_makes_the_image_say_less():
    run = threads({FIRST: teb(FIRST)})
    ask(run, "NtCreateThreadEx", OUT + 0x10, 0x1FFFFF, 0, SELF, INJECTED)
    ask(run, "NtCreateEvent", OUT + 0x10, 0x1F0003, 0, 0, 0)
    ask(run, "NtTerminateThread", number(run, OUT + 0x10))  # not a thread
    ask(run, "NtTerminateProcess", 0x40)
    assert about(run, LAST) == (0, "image")
    assert ask(run, "NtWaitForSingleObject", number(run, OUT + 0x10), 0, SECOND).status == 0x102
    ask(run, "NtTerminateThread", 0x40)  # may have been the only other one
    assert about(run, LAST) == (0, "assumed")


@pytest.mark.parametrize("opened", [False, True])
@pytest.mark.parametrize("timeout, choice, basis", [(0, None, "assumed"), (SECOND, None, "image"), (SECOND, "object signaled", "assumed")])
def test_a_wait_may_have_ended_the_thread_that_the_image_has(timeout, choice, basis, opened):
    for name, first in (("NtWaitForSingleObject", ()), ("NtWaitForMultipleObjects", (1,)), ("NtWaitForMultipleObjects", (0,))):
        run, handle = threads({FIRST: teb(FIRST)}), 0x40
        if opened:
            run.write(CONTEXT + 0x20, struct.pack("<QQ", 4320, 7777))
            ask(run, "NtOpenThread", OUT + 0x10, 0x1FFFFF, 0, CONTEXT + 0x20)
            handle = number(run, OUT + 0x10)
        run.write(CONTEXT + 0x400, struct.pack("<Q", handle))
        what = (1, CONTEXT + 0x400, *first) if first else (handle,)
        assert ask(run, name, *what, 0, timeout, choice=choice).status == (0x102 if basis == "image" else 0)
        assert about(run, LAST) == (0, basis)


def test_an_event_that_ends_a_wait_is_no_thread():
    run = threads({FIRST: teb(FIRST)})
    ask(run, "NtSetEvent", 0x40)
    ask(run, "NtWaitForSingleObject", 0x40)
    ask(run, "NtCreateEvent", OUT + 0x10, 0x1F0003, 0, 0, 0)
    ask(run, "NtWaitForSingleObject", number(run, OUT + 0x10))
    assert about(run, LAST) == (0, "image")


def test_the_running_thread_is_not_suspended():
    run = threads()
    assert about(run, SUSPENDED) == (0, "image")
    ask(run, "NtDuplicateObject", SELF, THREAD, SELF, OUT + 0x10, 0, 0, 2)
    copy = number(run, OUT + 0x10)
    assert [about(run, SUSPENDED, handle) for handle in (copy, copy + 3)] == [(0, "assumed")] * 2
    assert about(run, SUSPENDED, 0x40) == NOTHING


def test_what_the_kernel_knows_is_not_made_up():
    run = threads()
    for kind, size in {0: 48, 16: 4, 17: 1, 24: 4, 42: 4, 1: 32, 9: 8, 23: 16}.items():
        for handle in (THREAD, 0x40):
            assert about(run, kind, handle, size) == NOTHING


def test_a_handle_of_the_image_is_not_a_wrong_one():
    run = threads()
    assert about(run, 0, 0x40, 48, buffer=0x123 << 4) == (0xC0000005, "assumed")  # if it is a thread at all
    assert about(run, 0, THREAD, 48, buffer=0x123 << 4) == (0xC0000005, "image")
    assert about(run, LAST, 0x40, buffer=0x123 << 4) == (0xC0000005, "image")  # nobody looks at the handle


def test_a_register_that_was_not_recovered_is_no_wrong_argument():
    run, gone = threads(), engine.poison(14)
    assert about(run, LAST, gone) == (1, "assumed")
    assert [about(run, kind, gone) for kind in (SUSPENDED, 16)] == [NOTHING] * 2
    for kind in (LAST, SUSPENDED):
        assert [about(run, kind, buffer=gone), about(run, kind, p_length=gone)] == [NOTHING] * 2


def test_nothing_else_to_ask():
    run = threads()
    for kind in (LAST, SUSPENDED, 0):
        assert kernel.alternatives(kernel.Call("NtQueryInformationThread", run, [THREAD, kind, OUT, 4] + [0] * 8)) == ()


def new_thread(run, flags=1, process=SELF, at=INJECTED):
    ask(run, "NtCreateThreadEx", OUT + 0x20, 0x1FFFFF, 0, process, at, 0, flags)
    return number(run, OUT + 0x20)


def copy_of(run, handle):
    ask(run, "NtDuplicateObject", SELF, handle, SELF, OUT + 0x20, 0, 0, 2)
    return number(run, OUT + 0x20)


def questions(run, name, *args):
    return kernel.alternatives(kernel.Call(name, run, [*args, *[0] * (12 - len(args))]))


def change(run, name, handle, choice=None):
    """The answer to a change of the suspend count, with the count before it if there is one."""
    run.write(OUT, b"\xcc" * 4)
    reply = ask(run, f"Nt{name}Thread", handle, OUT, choice=choice)
    before = run.read(OUT, 4)
    return reply.status, reply.basis, None if before == b"\xcc" * 4 else int.from_bytes(before, "little")


@pytest.mark.parametrize("flags", [0, 1, 4])
def test_the_trace_knows_how_often_its_threads_are_suspended(flags):
    run = threads()
    thread, other = new_thread(run, flags), new_thread(run, 1)  # two that begin at the same address
    assert [run.world.handles[handle].name for handle in (thread, other)] == [f"thread at {INJECTED:#x}", f"thread at {INJECTED:#x} (2)"]
    copy, count = copy_of(run, thread), flags & 1
    assert questions(run, "NtSuspendThread", thread, OUT) == ()
    assert change(run, "Suspend", thread) == (0, "assumed", count)
    assert change(run, "Suspend", copy + 3) == (0, "assumed", count + 1)  # the two lowest bits do not count
    assert about(run, SUSPENDED, copy) == (count + 2, "assumed")
    ask(run, "NtClose", thread)
    for before in [*range(count + 2, 0, -1), 0, 0]:
        assert change(run, "AlertResume" if before % 2 else "Resume", copy) == (0, "assumed", before)
    assert change(run, "Resume", other) == (0, "assumed", 1)
    assert ask(run, "NtSuspendThread", other).detail == "suspend count 0 -> 1"


def test_threads_without_a_name_are_not_the_same():
    run = threads()
    for handle in (0x44, 0x48):
        run.world.handles[handle] = Handle("thread")
    assert change(run, "Suspend", 0x44, "thread was running") == (0, "forced", 0)
    assert [change(run, "Suspend", handle) for handle in (0x44, 0x48)] == [(0, "assumed", 1), (*NOTHING, None)]


def test_what_a_handle_has_to_allow_to_suspend_a_thread():
    run = threads()
    thread = new_thread(run)
    for right, results in {2: (0, 0, 0), 0x1000: (0xC0000022, 0, 0xC0000022), 1: (0xC0000022,) * 3}.items():
        ask(run, "NtDuplicateObject", SELF, thread, SELF, OUT + 0x20, right)
        copy = number(run, OUT + 0x20)
        assert tuple(change(run, name, copy)[0] for name in ("Suspend", "Resume", "AlertResume")) == results
    reply = ask(run, "NtSuspendThread", SELF)
    assert (reply.status, reply.basis) == (0xC0000024, "image")
    reply = ask(run, "NtSuspendThread", SELF, 0x123)  # the pointer comes first
    assert (reply.status, reply.basis) == (0xC0000005, "image")


def test_a_thread_can_only_be_suspended_so_often():
    run = threads()
    thread = new_thread(run, 0)
    for before in range(127):
        assert change(run, "Suspend", thread) == (0, "assumed", before)
    assert change(run, "Suspend", thread) == (0xC000004A, "assumed", None)
    assert change(run, "Resume", thread) == (0, "assumed", 127)


@pytest.mark.parametrize("handle", [0, 0x40])
def test_a_thread_that_has_ended_is_not_suspended_any_more(handle):
    run = threads()
    handle = handle or new_thread(run)
    run.write(CONTEXT, struct.pack("<48xI", 0x100001))
    ask(run, "NtTerminateThread", handle)
    assert change(run, "Suspend", handle) == (0xC000004B, "assumed", 0)
    for name, *args in (("NtGetContextThread", CONTEXT), ("NtSetContextThread", CONTEXT), ("NtQueueApcThread", INJECTED)):
        reply = ask(run, name, handle, *args)
        assert (reply.status, reply.basis) == (0xC0000001, "assumed")
        assert questions(run, name, handle, *args) == ()


@pytest.mark.parametrize("name, before, choice", [
    ("Suspend", 0, "thread was running"), ("Resume", 1, "thread was suspended"), ("AlertResume", 1, "thread was suspended")])  # fmt: skip
def test_the_image_does_not_tell_how_often_its_threads_are_suspended(name, before, choice):
    run = threads()
    assert change(run, name, 0x40) == (*NOTHING, None)
    assert [questions(run, f"Nt{name}Thread", 0x40, at) for at in (OUT, 0, 0x123)] == [(choice,), (), ()]
    reply = ask(run, f"Nt{name}Thread", 0x40)  # nobody wants to know
    assert (reply.status, reply.basis, reply.detail) == (0, "assumed", "suspend count is not known")
    assert change(run, name, 0x40, choice) == (0, "forced", before)
    assert change(run, "Resume", 0x43) == (0, "assumed", 1 - before)  # known from now on
    assert questions(run, "NtSuspendThread", 0x40, OUT) == ()
    assert change(run, name, 0x44) == (*NOTHING, None)
    assert about(run, LAST) == (1, "assumed")  # that is no new thread


def itself(run):
    """Other handles to the thread that runs: a copy, a copy of that, and one that was opened by its ID."""
    run.write(TEB + 0x48, struct.pack("<Q", 5000))
    run.write(CONTEXT, struct.pack("<QQ", 0, 5000))
    ask(run, "NtOpenThread", OUT + 0x20, 0x1FFFFF, 0, CONTEXT)
    opened, copy = number(run, OUT + 0x20), copy_of(run, THREAD)
    return opened, copy, copy_of(run, copy), copy + 3


def test_the_running_thread_by_any_handle():
    run = threads()
    others = itself(run)
    assert ask(run, "NtResumeThread", THREAD).detail == "was not suspended"
    assert [change(run, "Resume", handle) for handle in (THREAD, *others)] == [(0, "image", 0)] + [(0, "assumed", 0)] * 4
    assert change(run, "Suspend", THREAD) == change(run, "Suspend", others[0]) == (0, "assumed", 0)  # until another one resumes it
    context(run, 0x100010, dr0=INJECTED, dr7=1)
    ask(run, "NtSetContextThread", THREAD, CONTEXT)  # something to remember
    ask(run, "NtWaitForSingleObject", others[0])
    assert change(run, "Suspend", others[0]) == (0, "assumed", 0)  # did not end
    for name in ("NtSuspendThread", "NtResumeThread", "NtGetContextThread", "NtSetContextThread", "NtQueueApcThread"):
        assert {ask(run, name, handle, CONTEXT).target for handle in (THREAD, *others)} == {"current thread"}
    run.write(CONTEXT, struct.pack("<QQ", 0, 6000))
    ask(run, "NtOpenThread", OUT + 0x20, 0x1FFFFF, 0, CONTEXT)
    assert change(run, "Resume", number(run, OUT + 0x20)) == (*NOTHING, None)
    for handle in others:
        assert ask(run, "NtTerminateThread", handle).stop == "thread exited"
        assert not ask(run, "NtTerminateProcess", handle).stop


def test_without_its_id_no_thread_is_the_running_one():
    run = threads()
    for tid in (0, 1):
        run.write(CONTEXT, struct.pack("<QQ", 0, tid))
        ask(run, "NtOpenThread", OUT + 0x20, 0x1FFFFF, 0, CONTEXT)
        assert change(run, "Resume", number(run, OUT + 0x20)) == (*NOTHING, None)


def test_a_thread_ends_for_all_its_handles():
    run = threads()
    run.write(CONTEXT, struct.pack("<QQ", 0, 6000))
    opened = []
    for _ in range(2):
        ask(run, "NtOpenThread", OUT + 0x20, 0x1FFFFF, 0, CONTEXT)
        opened.append(number(run, OUT + 0x20))
    made = new_thread(run)
    for one, other in (opened, (made, copy_of(run, made))):
        assert ask(run, "NtWaitForSingleObject", other, 0, SECOND).status == 0x102
        ask(run, "NtTerminateThread", one)
        assert [ask(run, "NtWaitForSingleObject", handle, 0, SECOND).status for handle in (one, other)] == [0, 0]
    assert ask(run, "NtWaitForSingleObject", 0x40, 0, SECOND).status == 0x102


def test_a_new_process_waits_until_its_thread_is_resumed():
    run = threads()
    for flags in (0, 1):
        ask(run, "NtCreateUserProcess", OUT + 0x30, OUT + 0x20, 0, 0, 0, 0, 0, flags, choice="process starts")
        assert change(run, "Resume", number(run, OUT + 0x20)) == (0, "assumed", flags)
    assert about(run, LAST) == (1, "assumed")  # it is not a thread of this process


FLAGS = 0x10001F
FIELDS = dict(rip=0xF8, rsp=0x98, rcx=0x80, rdx=0x88, r8=0xB8, r9=0xC0, dr0=0x48, dr1=0x50, dr2=0x58, dr3=0x60, dr7=0x70)


def context(run, flags, **values):
    """A CONTEXT for a 64-bit program."""
    page = bytearray(b"\xcc" * 0x4B0 + bytes(0x20))
    struct.pack_into("<II6HI", page, 0x30, flags, 0x1F80, 0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B, 0x246)
    for name, value in dict(dict.fromkeys(FIELDS, 0), **values).items():
        struct.pack_into("<Q", page, FIELDS[name], value)
    run.write(CONTEXT, bytes(page))
    return bytes(page)


@pytest.mark.parametrize("flags, detail, basis", [
    (0x100001, "control", "image"), (0x100004, "segment", "image"), (0x100005, "control, segment", "image"), (0x100000, "no", "image"),
    (0x100002, "integer", "assumed"), (0x100008, "floating point", "assumed"), (0x100010, "debug", "assumed"),
    (0x10000B, "control, integer, floating point", "assumed")])  # fmt: skip
def test_what_is_sure_about_the_registers_of_the_running_thread(flags, detail, basis):
    """Its own ones.  The kernel does not keep all of them when a thread enters it."""
    run = threads()
    copy = copy_of(run, THREAD)
    for handle, expected in ((THREAD, basis), (copy, "assumed")):
        context(run, flags)
        reply = ask(run, "NtGetContextThread", handle, CONTEXT)
        assert (reply.status, reply.basis, reply.target, reply.detail) == (0, expected, "current thread", detail + " registers")
        reply = ask(run, "NtSetContextThread", handle, 0x123)
        assert (reply.status, reply.basis) == (0xC0000005, "image" if handle == THREAD else "assumed")
        assert questions(run, "NtGetContextThread", handle, CONTEXT) == (("debugger present",) if flags & 16 else ())


def test_what_a_context_leaves_out_is_as_after_any_other_call():
    run = threads()
    run.uc.reg_write(ux.UC_X86_REG_YMM3, 1 << 200 | 3 << 127 | 5)  # a CONTEXT has only half of it
    context(run, 0x100008)
    ask(run, "NtGetContextThread", THREAD, CONTEXT)
    assert int.from_bytes(run.read(CONTEXT + 0x1D0, 16), "little") == 1 << 127 | 5
    usual = {"rax": 0, "rcx": run.reg("rip"), "r11": run.reg("eflags")}
    context(run, 0x100001, rip=INJECTED, rsp=STACK, rcx=7)
    assert ask(run, "NtSetContextThread", THREAD, CONTEXT).registers == {**usual, "rip": INJECTED, "rsp": STACK, "eflags": 0x246}
    context(run, 0x100004)
    assert not ask(run, "NtSetContextThread", THREAD, CONTEXT).registers
    context(run, 0x100005, rip=INJECTED)
    run.write(CONTEXT + 0x38, b"\x23")  # 32-bit code
    reply = ask(run, "NtSetContextThread", THREAD, CONTEXT)
    assert (reply.basis, reply.target, reply.detail) == ("unmodelled", "current thread", f"rip={INJECTED:#x}")


def test_the_registers_of_other_threads_are_not_made_up():
    run = threads()
    for handle in (0x40, new_thread(run)):
        before = context(run, FLAGS)
        reply = ask(run, "NtGetContextThread", handle, CONTEXT)
        assert (reply.status, reply.basis) == NOTHING
        assert reply.detail == "control, integer, segment, floating point, debug registers: not known"
        assert questions(run, "NtGetContextThread", handle, CONTEXT) == ("registers can be read",)
        reply = ask(run, "NtGetContextThread", handle, CONTEXT, choice="registers can be read")
        assert (reply.status, reply.basis) == (0, "forced") and "not known, the memory stays as it is" in reply.detail
        assert run.read(CONTEXT, 0x4D0) == before


def test_breakpoints_of_a_debugger_and_of_the_trace():
    run = threads()
    shown = lambda: struct.unpack("<6Q", run.read(CONTEXT + 0x48, 48))  # noqa: E731
    for handle, choice, expected in ((THREAD, None, (0,) * 6), (THREAD, "debugger present", (run.reg("rip"), 0, 0, 0, 0, 1))):
        context(run, 0x100010)
        reply = ask(run, "NtGetContextThread", handle, CONTEXT, choice=choice)
        assert (reply.basis, shown()) == ("forced" if choice else "assumed", expected)
    context(run, 0x100010, dr0=INJECTED, dr1=INJECTED + 1, dr2=INJECTED + 5, dr3=1 << 47, dr7=0x59)  # the second is for all threads
    reply = ask(run, "NtSetContextThread", copy_of(run, THREAD), CONTEXT)
    assert (reply.status, reply.basis, reply.registers) == (0, "assumed", {})
    assert reply.detail == f"breakpoint={INJECTED:#x} breakpoint={INJECTED + 5:#x} breakpoint=0x0"
    context(run, 0x100010)
    assert questions(run, "NtGetContextThread", THREAD, CONTEXT) == ()  # the answer is known
    ask(run, "NtGetContextThread", THREAD, CONTEXT)
    assert shown() == (INJECTED, INJECTED + 1, INJECTED + 5, 0, 0, 0x51)


def exported(run, name):
    module = next(module for module in run.source.modules if module.name == "ntdll.dll")
    return pe.exports(run.source.read, module.base)[name]


@pytest.mark.parametrize("handle", [0x40, 0])
def test_where_another_thread_is_sent_to_can_be_seen(handle):
    run = threads()
    handle, target = handle or new_thread(run), exported(run, "NtClose")
    before = {name: run.reg(name) for name in engine.REGISTERS}
    context(run, 0x10001B, rip=target, rsp=STACK, rcx=INJECTED, rdx=2, r8=3, r9=4, dr1=target, dr7=4)
    run.write(CONTEXT + 0x38, bytes(12))  # segments: the kernel does not take them from another thread
    reply = ask(run, "NtSetContextThread", handle, CONTEXT)
    assert (reply.status, reply.basis, reply.registers) == (0, "assumed", None)
    assert reply.detail == f"rip=ntdll.dll!NtClose rcx={INJECTED:#x} rdx=0x2 r8=0x3 r9=0x4 breakpoint=ntdll.dll!NtClose"
    assert {name: run.reg(name) for name in engine.REGISTERS} == before
    context(run, 0x100001, rip=INJECTED, rcx=7)
    assert ask(run, "NtSetContextThread", handle, CONTEXT).detail == f"rip={INJECTED:#x}"
    context(run, 0x100010)
    assert (ask(run, "NtGetContextThread", THREAD, CONTEXT).status, run.read(CONTEXT + 0x48, 48)) == (0, bytes(48))  # of another thread


def test_a_thread_that_changes_its_own_registers_goes_on_there():
    code = f"""
    mov rbx, {CONTEXT:#x}
    mov dword [rbx + 0x30], 0x10000B
    mov r12, 0x1234567890
    movq xmm7, r12
    punpcklqdq xmm7, xmm7
    mov r10, -2
    mov rdx, rbx
    mov eax, {{NtGetContextThread}}
    syscall
    mov rax, [rbx + 0xF8]
    sub rax, [rbx + 0x80]
    mov [rbx + 0x20], rax
    mov eax, [rbx + 0x44]
    sub rax, [rbx + 0xD0]
    mov [rbx + 0x28], rax
    lea rax, [there]
    mov [rbx + 0xF8], rax
    mov qword [rbx + 0xE0], 0x99
    xor r12, r12
    pxor xmm7, xmm7
    mov r10, -2
    mov rdx, rbx
    mov eax, {{NtSetContextThread}}
    syscall
    ud2
there:
    mov [rbx], r12
    mov [rbx + 8], r13
    movdqu [rbx + 0x10], xmm7
    ret
    """
    (base,) = trace(code)
    assert base.stop == "thread function returned"
    got, given = [event for event in base.events if event.kind == "syscall"]
    assert (got.result, got.basis, given.result, given.basis) == ("SUCCESS", "assumed") * 2
    page = base.final.pages[CONTEXT]
    assert given.detail.startswith(f"rip={struct.unpack_from('<Q', page, 0xF8)[0]:#x} rcx=")
    assert struct.unpack_from("<6Q", page) == (0x1234567890, 0x99, 0x1234567890, 0x1234567890, 0, 0)  # rcx is rip and r11 the flags


@pytest.mark.parametrize("name, args, detail", [
    ("NtQueueApcThread", [INJECTED, 1, 2, 3], "0x{0:x}(0x1, 0x2, 0x3)"),
    ("NtQueueApcThreadEx", [0, INJECTED, 1, 2, 3], "0x{0:x}(0x1, 0x2, 0x3)"),
    ("NtQueueApcThreadEx2", [0, 0, INJECTED, 1, 2, 3], "0x{0:x}(0x1, 0x2, 0x3)"),
    ("NtQueueApcThread", ["NtClose", "NtClose", 2, 3], "ntdll.dll!NtClose(ntdll.dll!NtClose, 0x2, 0x3)"),
    ("NtQueueApcThread", ["NtContinue", CONTEXT, 0, 0], "ntdll.dll!NtContinue(0x{1:x}, 0x0, 0x0) rip=ntdll.dll!NtClose rcx=0x7 rdx=0x0 r8=0x0 r9=0x0"),
    ("NtQueueApcThread", ["NtContinue", 0x123, 0, 0], "ntdll.dll!NtContinue(0x123, 0x0, 0x0)"),
])  # fmt: skip
def test_what_another_thread_is_told_to_run_can_be_seen(name, args, detail):
    run = threads()
    context(run, 0x100003, rip=exported(run, "NtClose"), rcx=7)
    args = [exported(run, value) if isinstance(value, str) else value for value in args]
    for handle in (0x40, new_thread(run)):
        reply = ask(run, name, handle, *args)
        assert (reply.status, reply.basis, reply.detail) == (0, "assumed", detail.format(INJECTED, CONTEXT))
    assert ask(run, "NtTestAlert").status == 0  # not for this thread


@pytest.mark.parametrize("name, args", [("NtQueueApcThreadEx", [1]), ("NtQueueApcThreadEx", [0x44]), ("NtQueueApcThreadEx2", [0, 1]), ("NtQueueApcThreadEx2", [0x44, 0]), ("NtQueueApcThreadEx2", [0, 0x10000])])
def test_other_ways_to_queue_a_function_are_shown_but_not_modelled(name, args):
    run = threads()
    for handle in (0x40, THREAD):
        reply = ask(run, name, handle, *args, INJECTED, 1, 2, 3)
        assert (reply.status, reply.basis) == NOTHING
        assert reply.detail == f"{INJECTED:#x}(0x1, 0x2, 0x3)" + " at once" * (args[-1] == 1)
    reply = ask(run, "NtQueueApcThreadEx2", 0x40, 0, 2, INJECTED)
    assert (reply.status, reply.basis) == (0xC000000D, "image")
    assert ask(run, "NtTestAlert").status == 0


def test_a_function_that_the_thread_queued_to_itself_is_not_passed_over():
    run = threads()
    alerts = [("NtTestAlert",), ("NtDelayExecution", 1, SECOND), ("NtWaitForSingleObject", 0x40, 1, SECOND), ("NtWaitForMultipleObjects", 1, CONTEXT, 1, 1, SECOND)]
    run.write(CONTEXT, struct.pack("<Q", 0x40))
    assert [ask(run, *call).status for call in alerts] == [0, 0, 0x102, 0x102]
    ask(run, "NtQueueApcThread", copy_of(run, THREAD), INJECTED, 1, 2, 3)
    ask(run, "NtQueueApcThread", THREAD, INJECTED + 5)
    clock = run.clock()
    for call in alerts:
        reply = ask(run, *call)
        assert (reply.status, reply.basis) == NOTHING and (reply.target, reply.detail) == ("current thread", f"would run {INJECTED:#x}(0x1, 0x2, 0x3)")
    assert run.clock() == clock
    assert [ask(run, *call).status for call in (("NtDelayExecution", 0, SECOND), ("NtWaitForSingleObject", 0x40, 0, SECOND))] == [0, 0x102]


def test_registers_and_memory_that_were_not_recovered():
    run, gone = threads({TEB + 0x2000: bytes(PAGE), TEB + 0x3000: None}), engine.poison(14)
    context(run, 0x100001)
    for name in ("NtSuspendThread", "NtResumeThread", "NtGetContextThread", "NtSetContextThread"):
        reply = ask(run, name, THREAD, gone)
        assert (reply.status, reply.basis) == NOTHING
        assert questions(run, name, 0x40, gone) == ()
    assert ask(run, "NtResumeThread", gone).basis == ask(run, "NtQueueApcThread", gone, INJECTED).basis == "assumed"
    assert ask(run, "NtQueueApcThread", 0x40, gone, gone).basis == "assumed"
    place = TEB + 0x2F00
    run.write(place + 0x30, struct.pack("<I", 0x100008))  # the rest is on the next page, which is not in the image
    reply = ask(run, "NtSetContextThread", THREAD, place)
    assert (reply.basis, reply.target, reply.detail) == ("unmodelled", "current thread", f"context={place:#x}")
    for name in ("NtGetContextThread", "NtSetContextThread"):
        assert ask(run, name, THREAD, TEB + 0x3000).basis == "unmodelled"
        assert questions(run, name, 0x40, TEB + 0x3000) == ()


HERE, SIZES, LIST = OUT + 0x40, OUT + 0x60, CONTEXT + 0x600  # what a new thread is told, how long that is, and the list that asks for it
WHO, WHERE = 0x10003, 0x10004
BOTH = (WHO, 16, HERE, 0), (WHERE, 8, HERE + 16, 0)  # as CreateRemoteThreadEx asks
UNREADABLE, GONE, REFUSED = 0x123 << 4, engine.poison(14), (0xC0000005, "image")


def create(run, entries=BOTH, total=None, **other):
    """The answer to NtCreateThreadEx with an attribute list, the handle, and what the caller was told: process, thread and TEB."""
    run.write(HERE, b"\xcc" * 0x30)
    run.write(OUT + 0x20, b"\xcc" * 8)
    run.write(LIST, struct.pack("<Q", 8 + 32 * len(entries) if total is None else total) + b"".join(struct.pack("<4Q", *entry) for entry in entries))
    args = dict(p_handle=OUT + 0x20, access=0x1FFFFF, object=0, process=SELF, start=INJECTED, argument=7, flags=0, zero_bits=0, commit=0, limit=0, list=LIST)
    before, known = copy.deepcopy(run.world), run.read(OUT, 0x100)
    reply = ask(run, "NtCreateThreadEx", *{**args, **other}.values())
    if reply.status:
        assert (run.world, run.read(OUT, 0x100)) == (before, known)  # nothing happened
    return reply, number(run, OUT + 0x20), struct.unpack("<3Q", run.read(HERE, 24))


def basic(run, handle):
    """What class 0 tells about a thread: exit status, TEB, process, thread, processors, priority and its difference."""
    reply = ask(run, "NtQueryInformationThread", handle, 0, OUT + 0x80, 48, OUT + 0xB0)
    if reply.status:
        return reply.status, reply.basis
    assert reply.basis == "assumed" and number(run, OUT + 0xB0, 4) == 48
    return struct.unpack("<5Q2i", run.read(OUT + 0x80, 48))


def of_process(pid):
    """A process with a handle to another one."""
    run = threads()
    run.write(PEB + 0xB8, struct.pack("<I", 4))
    run.write(CONTEXT + 0x20, struct.pack("<QQ", pid, 0))
    ask(run, "NtOpenProcess", OUT + 0x20, 0x1FFFFF, 0, CONTEXT + 0x20)
    return run, number(run, OUT + 0x20)


def by_id(run, pid, tid):
    run.write(CONTEXT, struct.pack("<QQ", pid, tid))
    run.write(OUT + 0x20, b"\xcc" * 8)
    reply = ask(run, "NtOpenThread", OUT + 0x20, 0x1FFFFF, 0, CONTEXT)
    return (reply.status, reply.basis, reply.target), number(run, OUT + 0x20)


@pytest.mark.parametrize("wow64", [False, True])
def test_a_new_thread_has_an_id_and_a_teb(wow64):
    run, seen, size = threads(wow64=wow64), set(), 0x4000 if wow64 else 0x2000
    if wow64:
        run.write(TEB + 0x2030, struct.pack("<I", 0x3FF000))
    for sizes in (0, SIZES):
        entries = [(kind, length, at, sizes and sizes + 8 * index) for index, (kind, length, at, _) in enumerate(BOTH)]
        reply, handle, (pid, tid, address) = create(run, entries)
        assert (reply.status, reply.basis, reply.target) == (0, "assumed", "self")
        assert reply.detail == f"start={run.source.describe(INJECTED)} arg=0x7"  # the same each time, or a loop of these is not found
        assert (pid, tid % 4, address % PAGE) == (4320, 0, 0) and tid >= 0x100000
        assert struct.unpack("<2Q", run.read(SIZES, 16)) == ((16, 8) if sizes else (0xCCCCCCCCCCCCCCCC,) * 2)
        memory = bytearray(size)
        struct.pack_into("<Q8xQQ16xQ", memory, 0x30, address, 4320, tid, PEB)
        if wow64:
            struct.pack_into("<I4xII8xI", memory, 0x2018, address + 0x2000, 4320, tid, 0x3FF000)
        assert run.read(address, size) == memory and run.protection(address) == 4
        assert not run.is_mapped(address + size)
        seen |= {tid, address, handle}
    assert len(seen) == 6 and about(run, LAST) == (0, "assumed")


def test_a_thread_can_be_made_without_asking_for_its_id():
    run = threads()
    for entries, kind in (((), 0), (BOTH[:1], WHO), (BOTH[1:], WHERE), (((0x3000C, 16, CONTEXT, 0), (0x3000E, 4, CONTEXT + 2, 0)), 0)):
        reply, _, told = create(run, entries, **({} if entries else {"list": 0}))
        assert (reply.status, reply.basis) == (0, "assumed")
        assert [value != 0xCCCCCCCCCCCCCCCC for value in told] == [kind == WHO, kind == WHO, kind == WHERE]


@pytest.mark.parametrize("low", range(4))
def test_a_thread_in_another_process_has_its_teb_there(low):
    run, other = of_process(1000)
    for process, pid in ((other + low, 1000), (0x40, 0)):  # the second one is in the image, and which process it is is not known
        reply, handle, (owner, tid, address) = create(run, process=process)
        assert (reply.status, reply.basis, reply.target, owner) == (0, "assumed", "pid 1000" if pid else "<handle 0x40>", pid)
        assert basic(run, handle) == ((0x103, address, 1000, tid, 15, 8, 0) if pid else NOTHING)
        run.write(CONTEXT + 0x700, struct.pack("<QQ", 0, 0x10000))
        assert ask(run, "NtAllocateVirtualMemory", SELF, CONTEXT + 0x700, 0, CONTEXT + 0x708, 0x3000, 4).status == 0
        assert address and not run.is_mapped(address)  # nor does other memory of this process come there
    assert about(run, LAST) == (1, "assumed")


def test_a_thread_that_the_process_makes_by_a_handle_to_itself():
    run, itself = of_process(4320)
    _, handle, (pid, tid, address) = create(run, process=itself + 1)
    assert run.is_mapped(address) and basic(run, handle) == (0x103, address, pid, tid, 15, 8, 0) and pid == 4320
    assert about(run, LAST) == (0, "assumed")


def test_what_other_calls_say_about_a_new_thread():
    run, name = of_process(4320)[0], f"thread at {INJECTED:#x}"
    _, handle, (pid, tid, address) = create(run, flags=1)
    assert basic(run, handle) == basic(run, handle + 1) == basic(run, copy_of(run, handle)) == (0x103, address, pid, tid, 15, 8, 0)
    assert [about(run, kind, handle, THREAD_CLASSES[kind][1]) for kind in (16, 17, 24, 42)] == [NOTHING] * 4  # the kernel knows, not the trace
    ask(run, "NtClose", handle)
    assert by_id(run, 0, tid)[0] == (0, "assumed", name)  # the process may be left out
    answer, opened = by_id(run, pid, tid)
    assert answer == (0, "assumed", name) and basic(run, opened) == (0x103, address, pid, tid, 15, 8, 0)
    assert by_id(run, 1000, tid) == ((0xC000000B, "assumed", name), 0xCCCCCCCCCCCCCCCC)
    assert by_id(run, pid, tid + 4)[0] == (0, "assumed", f"tid {tid + 4}")
    assert [change(run, "Resume", opened) for _ in range(2)] == [(0, "assumed", 1), (0, "assumed", 0)]
    for processors, mask in ((1, 1), (64, TOP - 1), (0xFFFFFFFF, TOP - 1)):  # the program can write there
        run.write(PEB + 0xB8, struct.pack("<I", processors))
        assert basic(run, opened)[4] == mask % TOP
    run.write(PEB + 0xB8, bytes(4))
    assert basic(run, opened) == NOTHING
    run.write(PEB + 0xB8, struct.pack("<I", 4))
    ask(run, "NtTerminateThread", opened)
    assert basic(run, opened) == (0, 0, pid, tid, 15, 8, 0) and about(run, LAST) == (1, "assumed")


def test_new_threads_whose_id_or_process_is_not_known():
    run = threads()
    _, _, (_, tid, _) = create(run, process=0x40)
    assert by_id(run, 1000, tid)[0][0] == 0  # it may well be that one
    ask(run, "NtCreateUserProcess", OUT, OUT + 8, *[0] * 7, choice="process starts")
    assert by_id(run, 0, 0)[0][2] == "tid 0" and basic(run, number(run, OUT + 8)) == NOTHING


@pytest.mark.parametrize("change, expected", [
    ({"p_handle": 0}, REFUSED), ({"p_handle": CONTEXT + 0xFFC}, REFUSED), ({"p_handle": GONE}, NOTHING),
    ({"flags": 0x80}, NOTHING), ({"zero_bits": 1}, NOTHING), ({"commit": 1 << 31}, NOTHING), ({"limit": GONE}, NOTHING),
    ({"list": UNREADABLE}, REFUSED), ({"list": CONTEXT + 0xFFC}, REFUSED), ({"list": GONE}, NOTHING), ({"list": LIST + 1}, NOTHING),
    *[({"total": total}, NOTHING) for total in (0, 8, 0x27, 0x29, 0x38, 0x47, 0x2008, TOP - 0x18)], ({"total": 0x1008}, REFUSED),
    *[({"entries": (entry,)}, NOTHING) for entry in (
        (0, 0, 0, 0), (3, 16, HERE, 0), (0x20005, 8, HERE, 0), (WHO, 0, HERE, 0), (WHO, 8, HERE, 0), (WHO, 24, HERE, 0), (WHERE, 4, HERE, 0), (WHERE, TOP - 1, HERE, 0),
        (0x3000C, 8, HERE, 0), (WHO, 16, HERE + 2, 0), (WHERE, 8, HERE + 1, 0), (0x3000E, 4, HERE + 1, 0), (WHO, 16, GONE, 0), (WHO, 16, HERE, GONE))],
    *[({"entries": (entry,)}, REFUSED) for entry in (
        (WHO, 16, 0, 0), (WHO, 16, CONTEXT + 0xFF4, 0), (WHERE, 8, UNREADABLE, 0), (WHERE, 8, HERE, UNREADABLE), (WHERE, 8, HERE, CONTEXT + 0xFFC), (0x3000E, 4, 0, 0))],
    ({"entries": (*BOTH, BOTH[0])}, NOTHING), ({"entries": (*BOTH, (0x20005, 8, HERE, 0))}, NOTHING),  # the first ones are not carried out either
    ({"object": UNREADABLE}, REFUSED), ({"object": CONTEXT + 0xFD8}, REFUSED), ({"object": GONE}, NOTHING),
    *[({"object": place}, NOTHING) for place in ((0, 0, 0), (24, 0, 0), (48, 0x40, 0), (48, 0, CONTEXT))],
    *[({"process": handle}, (status, "image")) for handle, status in ((0, 0xC0000008), (3, 0xC0000008), (TOP - 3, 0xC0000008), (THREAD, 0xC0000024))],
    # The first thing that is wrong counts
    ({"p_handle": 0, "flags": 0x80}, REFUSED), ({"flags": 0x80, "list": UNREADABLE}, NOTHING), ({"list": UNREADABLE, "object": GONE}, REFUSED),
    ({"object": UNREADABLE, "process": 0}, REFUSED),
])  # fmt: skip
def test_threads_that_are_not_made(change, expected):
    run, options = threads(), dict(change)
    if isinstance(options.get("object"), tuple):
        run.write(CONTEXT + 0x80, struct.pack("<6Q", *options["object"], 0, 0, 0))
        options["object"] = CONTEXT + 0x80
    reply, _, _ = create(run, **options)
    assert (reply.status, reply.basis) == expected
    assert "start=" in reply.detail and "arg=0x7" in reply.detail


def test_a_list_that_is_not_in_the_image_or_not_aligned():
    run = threads()
    run.source.add_region(Region(WATCHED, WATCHED + 2 * PAGE, "PAGE_READWRITE"), bytes(2 * PAGE))
    run.source._pages[WATCHED + PAGE] = (None, SWAPPED)
    run.write(WATCHED + PAGE - 0x28, struct.pack("<5Q", 0x48, WHO, 16, HERE, 0))  # the second entry is on the page that is missing
    run.write(WATCHED + 2, struct.pack("<5Q", 0x28, WHO, 16, HERE, 0))  # a good list where Windows wants none
    for place in (WATCHED + PAGE - 0x28, WATCHED + PAGE, WATCHED + 2):
        reply, _, _ = create(run, list=place)
        assert (reply.status, reply.basis) == NOTHING


def test_a_thread_with_inherited_handle_and_security():
    run = threads()
    run.write(CONTEXT + 0x80, struct.pack("<6Q", 48, 0, 0, 2, CONTEXT, 0))  # from SECURITY_ATTRIBUTES
    assert create(run, object=CONTEXT + 0x80)[0].status == 0


def test_what_a_new_thread_has_after_the_program_changed_it():
    """Class 0 must not go on telling what a thread has at first."""
    for kind, known in ((2, False), (3, False), (4, False), (25, False), (30, False), (0x11, True), (38, True)):
        run, other = of_process(1000)
        for process in (SELF, other):
            _, handle, _ = create(run, process=process)
            before = basic(run, handle)
            ask(run, "NtSetInformationThread", copy_of(run, handle), kind, CONTEXT, 8)
            assert before[0] == 0x103 and basic(run, handle) == (before if known else NOTHING)
    run, other = of_process(1000)
    group = (0x3000C, 16, CONTEXT + 0x700, 0)
    _, handle, (_, tid, _) = create(run, (*BOTH, group))
    assert tid >= 0x100000 and basic(run, handle) == NOTHING  # which processors is in the attribute
    (_, there, _), (_, here, _) = create(run, process=other), create(run)
    ask(run, "NtTerminateProcess", other, 5)
    assert basic(run, there)[:2] == (5, 0) and basic(run, here)[0] == 0x103
