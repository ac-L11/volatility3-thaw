"""What the image knows about threads and the handles to them, and what is said about threads that cannot be run."""
import struct
import subprocess
from dataclasses import replace
from types import SimpleNamespace

import fakewin
import make_image
import pytest
import thaw
from fakewin import CONTEXT, INJECTED, STACK, TEB
from test_core import wow64
from test_plugin import PLUGINS, TABLES, run
from test_process import FIRST, LAST, NOTHING, SELF, SUSPENDED, THREAD, about, create, of_process, teb, threads
from test_running import low_process, plugin  # noqa: F401
from test_sync import OUT, SECOND, ask, number
from thawcore import engine, kernel, source
from thawcore.source import Opened, ThreadFacts
from unicorn import x86_const as ux
from volatility3.framework.exceptions import InvalidAddressException

images = pytest.mark.skipif(not TABLES, reason="THAW_ISF missing")
every_table = pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])

# --- the answers ------------------------------------------------------------------------------------------

ITSELF = ThreadFacts(4320, 7777, TEB, None, 0xF, 9, 1, {16: 0, 17: 1, 24: 5, 42: 0})
HELPER = ThreadFacts(4320, 5001, TEB + 0x4000, None, 3, 8, -16, {17: 0, 24: 5, 42: 1})
GONE = ThreadFacts(1000, 5002, 0, 0xDEAD, 3, 8, 0, {})
FAR = ThreadFacts(1000, 5003, TEB, None, 3, 8, 0, {24: 5})  # by chance at the same address, but in another process
OPENED = {
    0x40: Opened("thread", 0x1FFFFF, HELPER), 0x44: Opened("event", 0x1F0003), 0x48: Opened("thread", 0x100000, HELPER),
    0x4C: Opened("thread", 0x1FFFFF), 0x50: Opened("thread", 0x800, GONE), 0x54: Opened("thread", 0x1FFFFF, ITSELF),
    0x5C: Opened("thread", 0x40, HELPER), 0x60: Opened("thread", 0x1FFFFF, FAR),
}  # fmt: skip


def known(pages=()):
    run = threads(pages)
    run.source.opened, run.source.own_thread = OPENED.get, {TEB: ITSELF}.get
    return run


def basic(run, handle=THREAD, choice=None, p_length=OUT + 0x40):
    """The answer of class 0 as (status, TEB, process, thread, CPUs, priority, base priority), and its basis."""
    run.write(OUT, b"\xcc" * 0x50)
    reply = ask(run, "NtQueryInformationThread", handle, 0, OUT, 48, p_length, choice=choice)
    if reply.status:
        assert run.read(OUT, 0x50) == b"\xcc" * 0x50
        return reply.status, reply.basis
    assert run.read(OUT + 4, 4) == bytes(4) and run.read(OUT + 0x30, 0x20) == (b"\xcc" * 16 + (struct.pack("<I", 48) if p_length else b"\xcc" * 4) + b"\xcc" * 12)
    return struct.unpack("<I4x4Q2i", run.read(OUT, 48)), reply.basis


def asked(run, handle, size=48, buffer=OUT, kind=0):
    return kernel.alternatives(kernel.Call("NtQueryInformationThread", run, [handle, kind, buffer, size] + [0] * 8))


def test_basic_information_of_the_running_thread():
    run = known()
    answer = 0x103, TEB, 4320, 7777, 0xF, 9, 1
    assert basic(run) == basic(run, p_length=0) == basic(run, 0x54) == (answer, "image")
    ask(run, "NtDuplicateObject", SELF, THREAD, SELF, OUT + 0x60, 0, 0, 2)
    copy = number(run, OUT + 0x60)
    run.source.opened = {**OPENED, copy: OPENED[0x40]}.get  # what this number stood for in the image does not matter
    assert [basic(run, handle) for handle in (copy, copy + 3)] == [(answer, "assumed")] * 2
    assert [about(run, kind, size=size) for kind, size in ((16, 4), (24, 4), (42, 4))] == [(0, "image"), (5, "image"), (0, "image")]
    assert ask(run, "NtQueryInformationThread", THREAD, 17, OUT, 1).status == 0 and run.read(OUT, 1) == b"\1"
    assert [asked(run, handle) for handle in (THREAD, 0x54, copy)] == [()] * 3  # it runs, so it has not ended
    run.set_reg("gs_base", TEB + 0x8000)
    assert basic(run) == NOTHING


def test_basic_information_of_a_thread_that_the_image_has_a_handle_to():
    run = known()
    answer = 0x103, TEB + 0x4000, 4320, 5001, 3, 8, -16
    assert basic(run, 0x40) == basic(run, 0x43) == basic(run, 0x5C) == (answer, "image")  # the two lowest bits do not count
    detail = ask(run, "NtQueryInformationThread", 0x40, 0, OUT, 48).detail
    assert detail == "basic information: thread 5001 of process 4320 has not ended"
    assert basic(run, 0x50) == ((0xDEAD, 0, 1000, 5002, 3, 8, 0), "image")
    assert ask(run, "NtQueryInformationThread", 0x50, 0, OUT, 48).detail.endswith("thread 5002 of process 1000 ended with 0xdead")
    assert [about(run, kind, 0x40, size) for kind, size in ((16, 4), (24, 4), (35, 4), (42, 4))] == [NOTHING, (5, "image"), NOTHING, (1, "image")]
    # What the handle stands for, and what it allows
    assert basic(run, 0x44) == (0xC0000024, "image") and basic(run, 0x48) == (0xC0000022, "image")
    assert about(run, 16, 0x50) == (0xC0000022, "image")  # this class needs more than class 0
    assert basic(run, 0x4C) == basic(run, 0x58) == NOTHING  # the thread, or the handle, is not in the image
    run.set_reg("gs_base", 0)
    assert basic(run, 0x40) == (answer, "image")


def test_the_thread_may_have_ended_since():
    run = known({FIRST: teb(FIRST)})
    assert asked(run, 0x40) == asked(run, 0x42) == ("thread has ended",)
    assert [asked(run, handle) for handle in (0x44, 0x48, 0x4C, 0x50, 0x58)] == [()] * 5
    assert [asked(run, 0x40, 47), asked(run, 0x40, buffer=0x1230), asked(run, 0x40, 4, kind=24)] == [()] * 3
    assert about(run, LAST) == (0, "image")  # questions change nothing
    ended = 0, 0, 4320, 5001, 3, 8, -16
    assert basic(run, 0x40, "thread has ended") == (ended, "forced")
    assert basic(run, 0x40) == (ended, "assumed") and asked(run, 0x40) == ()  # and it stays so
    assert ask(run, "NtWaitForSingleObject", 0x40, 0, SECOND).status == 0
    assert about(run, LAST) == (0, "assumed")
    assert basic(run, 0x50)[0][0] == 0xDEAD


def test_a_wait_and_the_basic_information_agree():
    for wait in (("NtWaitForSingleObject", 0x40), ("NtWaitForMultipleObjects", 1, CONTEXT + 0x400, 1)):
        run = known()
        run.write(CONTEXT + 0x400, struct.pack("<Q", 0x40))
        assert ask(run, *wait, 0, SECOND).status == 0x102 and basic(run, 0x40)[0][0] == 0x103
        assert asked(run, 0x40) == ("thread has ended",)
        assert ask(run, *wait).status == 0  # without a limit, it ends with the thread
        assert basic(run, 0x40) == ((0, 0, 4320, 5001, 3, 8, -16), "assumed")
    reply = ask(run, "NtWaitForSingleObject", 0x50, 0, SECOND)  # had ended before
    assert (reply.status, reply.basis) == (0, "image") and basic(run, 0x50)[0][0] == 0xDEAD
    ask(run, "NtWaitForSingleObject", 0x44)
    assert ask(run, "NtWaitForSingleObject", 0x44, 0, SECOND).status == 0x102  # an event may be cleared again


def test_a_thread_that_the_trace_ended():
    run = known()
    ask(run, "NtTerminateThread", 0x40, 0x1_0000_0007)
    assert basic(run, 0x40) == ((7, 0, 4320, 5001, 3, 8, -16), "assumed") and asked(run, 0x40) == ()
    ask(run, "NtTerminateThread", 0x50, 7)
    assert basic(run, 0x50) == ((0xDEAD, 0, 1000, 5002, 3, 8, 0), "image")  # it was too late for that


def test_one_thread_by_several_handles():
    run = known()
    ask(run, "NtTerminateThread", 0x40, 7)
    ask(run, "NtTerminateThread", 0x5C, 8)  # too late
    assert basic(run, 0x40) == basic(run, 0x5C) == ((7, 0, 4320, 5001, 3, 8, -16), "assumed")
    run = known()
    run.write(CONTEXT, struct.pack("<QQ", 4320, 5001))
    ask(run, "NtOpenThread", OUT + 0x60, 0x1FFFFF, 0, CONTEXT)
    ask(run, "NtTerminateThread", number(run, OUT + 0x60), 7)
    assert basic(run, 0x40)[0][0] == 7 and asked(run, 0x5C) == ()
    run = known()
    assert about(run, SUSPENDED, 0x54)[0] == about(run, SUSPENDED)[0] == 0
    ask(run, "NtSetInformationThread", 0x54, 3, OUT, 4)
    assert basic(run) == basic(run, 0x54) == NOTHING  # the running thread has a handle to itself
    assert ask(run, "NtTerminateThread", 0x54, 7).stop == "thread exited"


# --- the registers of 32-bit code -------------------------------------------------------------------------

AREA, HERE = CONTEXT + 0x900, CONTEXT + 0x400  # where wow64cpu.dll keeps them, and the memory of the caller
FLAGS, FLOATS, SEGMENTS, INTEGERS, CONTROLS, EXTENDED = 0, 0x1C, 0x8C, 0x9C, 0xB4, 0xCC  # WOW64_CONTEXT in winnt.h


def low(flag=0, slots=True, wow64=True):
    """A thread of a WoW64 process, and what it keeps: every register is 0x11, the flags in front are ``flag``."""
    run = threads({TEB + 0x1000: struct.pack("<Q", AREA).rjust(0x490, b"\0").ljust(0x1000, b"\0") if slots else None}, wow64)
    run.source.opened, run.source.own_thread = OPENED.get, {TEB: ITSELF}.get
    run.write(AREA, struct.pack("<I", 0xAB00 | flag) + b"\x11" * 0x2CC)
    return run


def move(run, name, flags, handle=THREAD, size=0x2CC, fill=b"\x22", choice=None):
    """The status and basis of the call, and the WOW64_CONTEXT of the caller after it."""
    run.write(HERE, struct.pack("<I", flags) + fill * 0x2C8)
    run.write(OUT, b"\xcc" * 8)
    reply = ask(run, f"Nt{name}InformationThread", handle, 29, HERE, size, OUT, choice=choice)
    assert run.read(OUT, 8) == (struct.pack("<I", 0x2CC) if name == "Query" and not reply.status else b"\xcc" * 4) + b"\xcc" * 4
    return (reply.status, reply.basis), run.read(HERE, 0x2CC)


@pytest.mark.parametrize("flags, parts", [
    (0x10001, [(CONTROLS, EXTENDED)]), (0x10002, [(INTEGERS, CONTROLS)]), (0x10004, [(SEGMENTS, INTEGERS)]),
    (0x10008, [(FLOATS, SEGMENTS)]), (0x10010, [(4, FLOATS)]), (0x10020, [(EXTENDED, 0x2CC)]), (0x1003F, [(4, 0x2CC)]),
    (0x10000, []), (0x10041, [(CONTROLS, EXTENDED)]), (3, [(INTEGERS, EXTENDED)]), (0x7FF0_0003, [(INTEGERS, EXTENDED)]),  # Windows repairs these flags
])  # fmt: skip
def test_only_the_registers_that_the_flags_name_are_moved(flags, parts):
    inside = [any(start <= at < end for start, end in parts) for at in range(0x2CC)]
    run = low(flag=1)
    answer, _ = move(run, "Set", flags)
    assert answer == (0, "image")
    assert run.read(AREA, 4 + 0x2CC) == struct.pack("<I", 0xAB01) + bytes(0x22 if there else 0x11 for there in inside)
    run = low(flag=1)
    answer, given = move(run, "Query", flags)
    assert answer == (0, "assumed" if flags & 0x78 else "image")
    assert given == struct.pack("<I", flags) + bytes(0x11 if there else 0x22 for there in inside)[4:]


@pytest.mark.parametrize("name", ["Set", "Query"])
def test_what_wow64cpu_did_not_keep_comes_from_the_processor(name):
    run = low()
    run.set_reg("mxcsr", 0x1FA0), run.set_reg("fpcw", 0x27F)
    for i in range(8):
        run.set_reg(f"ymm{i}", 0x33 + i)
    move(run, name, 0x10002)
    kept = run.read(AREA, 4 + 0x2CC)
    assert kept[0] == 1 and kept[1] == 0xAB  # from now on, all of them count
    kept = kept[4:]
    assert number_in(kept, FLOATS) == number_in(kept, EXTENDED, 2) == 0x27F and number_in(kept, EXTENDED + 24) == 0x1FA0
    assert [number_in(kept, EXTENDED + 160 + 16 * i, 16) for i in range(8)] == [0] * 6 + [0x39, 0x3A]  # a system call clears six
    assert kept[CONTROLS:EXTENDED] == b"\x11" * 24 and kept[EXTENDED + 288 :] == b"\x11" * 224
    run.set_reg("mxcsr", 0x1F80)
    move(run, name, 0x10002)
    assert number_in(run.read(AREA + 4, 0x2CC), EXTENDED + 24) == 0x1FA0  # but only once


def test_the_numbers_of_the_coprocessor_are_kept_from_its_top():
    run = low()
    write, one, pi = run.uc.reg_write, (1 << 63, 0x3FFF), (0xC90FDAA22168C235, 0x4000)
    write(ux.UC_X86_REG_FPSW, 6 << 11), write(ux.UC_X86_REG_FPTAG, 0x0FFF)  # two are in use, and number 6 is the top
    write(ux.UC_X86_REG_FP6, one), write(ux.UC_X86_REG_FP7, pi)
    move(run, "Set", 0x10002)
    kept = run.read(AREA + 4, 0x2CC)
    assert (number_in(kept, FLOATS + 4), number_in(kept, FLOATS + 8), kept[EXTENDED + 4]) == (6 << 11, 0x0FFF, 0xC0)
    for at in (FLOATS + 28, FLOATS + 38), (EXTENDED + 32, EXTENDED + 48):
        assert [struct.unpack_from("<QH", kept, i) for i in at] == [one, pi]


def number_in(data, at, size=4):
    return int.from_bytes(data[at : at + size], "little")


def test_a_thread_reads_what_it_saved_by_any_handle_to_itself():
    run = low()
    assert move(run, "Set", 0x1003F, handle=0x54)[0] == (0, "image")
    assert move(run, "Query", 0x1003F, handle=0x54, fill=b"\0")[1] == struct.pack("<I", 0x1003F) + b"\x22" * 0x2C8


def test_registers_of_32_bit_code_that_are_refused_or_not_known():
    untouched = lambda run: run.read(AREA, 8) == struct.pack("<I", 0xAB00) + b"\x11" * 4  # noqa: E731
    for name in ("Set", "Query"):
        run = low()
        assert [move(run, name, 0x10001, size=size)[0] for size in (0x2C8, 0x2D0, 0)] == [(0xC0000004, "image")] * 3
        reply = ask(run, f"Nt{name}InformationThread", THREAD, 29, 0x1230, 0x2CC)
        assert (reply.status, reply.basis) == (0xC0000005, "image") and untouched(run)
        reply = ask(run, f"Nt{name}InformationThread", THREAD, 29, HERE + 2, 0x2CC)
        assert (reply.status, reply.basis) == (0x80000002, "image") and untouched(run)
        run = low(wow64=False)
        assert move(run, name, 0x10001)[0] == (0xC000000D, "image") and untouched(run)
        run = low(slots=False)
        assert move(run, name, 0x10001)[0] == NOTHING and untouched(run)
    run = low()
    ask(run, "NtDuplicateObject", SELF, THREAD, SELF, OUT + 0x60, 0, 0, 2)
    ask(run, "NtDuplicateObject", SELF, number(run, OUT + 0x60), SELF, OUT + 0x60, 0x800, 0, 0)
    copy = number(run, OUT + 0x60)  # it allows neither
    assert [move(run, name, 0x10001, handle=copy)[0] for name in ("Set", "Query")] == [(0xC0000022, "image")] * 2 and untouched(run)
    assert move(run, "Query", 0x10001, handle=0x40)[0] == NOTHING  # another thread
    assert move(run, "Set", 0x10001, handle=0x40)[0] == (0, "assumed") and untouched(run)
    assert move(run, "Query", 0x10001, handle=0x44)[0] == (0xC0000024, "image")  # an event
    run.source.opened = {0x64: Opened("thread", 8, ITSELF), 0x68: Opened("thread", 0x840, ITSELF)}.get
    assert [move(run, "Query", 0x10001, handle=handle)[0] for handle in (0x64, 0x68)] == [(0, "image"), (0xC0000022, "image")]


def test_a_debugger_may_show_in_the_debug_registers():
    run = low(flag=1)
    look = lambda flags, handle=THREAD, size=0x2CC: (  # noqa: E731
        run.write(HERE, struct.pack("<I", flags)), asked(run, handle, size, HERE, 29))[1]  # fmt: skip
    assert [look(0x10010), look(0x1001F), look(0x10010, 0x54)] == [("debugger present",)] * 3
    assert [look(0x1003F), look(0x10007), look(0x10010, 0x40), look(0x10010, size=4)] == [()] * 4  # wow64.dll asks for 0x1003F
    run.write(AREA + 4 + CONTROLS + 4, struct.pack("<I", 0x401000))  # Eip
    answer, given = move(run, "Query", 0x10010, choice="debugger present")
    assert answer == (0, "forced") and struct.unpack_from("<6I", given, 4) == (0x401000, 0, 0, 0, 0, 1)
    run.source.wow64 = False
    assert look(0x10010) == ()


def test_threads_of_a_process_that_the_trace_ended():
    run, other = of_process(1000)
    run.source.opened, run.source.own_thread = OPENED.get, {TEB: ITSELF}.get
    assert basic(run, 0x60) == ((0x103, TEB, 1000, 5003, 3, 8, 0), "image") and asked(run, 0x60) == ("thread has ended",)
    ask(run, "NtTerminateProcess", other, 5)
    assert basic(run, 0x60) == about(run, 24, 0x60) == NOTHING and asked(run, 0x60) == ()  # which process it was is not always known
    assert basic(run, 0x40)[1] == basic(run)[1] == "image"  # it was not this one
    run, other = of_process(1000)
    _, handle, _ = create(run, process=other)
    ask(run, "NtTerminateThread", handle, 7)
    ask(run, "NtTerminateProcess", other, 5)
    assert basic(run, handle)[0][0] == 7


def test_a_new_thread_has_the_priority_of_its_process():
    run, other = of_process(1000)
    run.source.processes = [replace(process, priority=13 if process.pid == 1000 else 6) for process in run.source.processes]
    assert [basic(run, create(run, process=process)[1])[0][5:] for process in (SELF, other)] == [(6, 0), (13, 0)]
    assert basic(run, create(run, process=0x40)[1]) == NOTHING


def test_a_thread_that_the_trace_made_may_have_ended_too():
    run, _ = of_process(4320)
    _, handle, (pid, tid, address) = create(run)
    assert basic(run, handle) == ((0x103, address, pid, tid, 0xF, 8, 0), "assumed")
    assert asked(run, handle) == ("thread has ended",)
    assert basic(run, handle, "thread has ended") == ((0, 0, pid, tid, 0xF, 8, 0), "forced")
    assert basic(run, handle) == ((0, 0, pid, tid, 0xF, 8, 0), "assumed") and asked(run, handle) == ()
    _, handle, _ = create(run)
    ask(run, "NtSetInformationThread", handle, 3, OUT, 4)
    assert basic(run, handle) == NOTHING


@pytest.mark.parametrize("handle", [THREAD, 0x40])
def test_what_the_trace_changed_is_not_read_from_the_image(handle):
    run = known()
    for kind in (9, 17, 24):  # none of them has to do with class 0
        ask(run, "NtSetInformationThread", handle, kind, OUT, 4)
    assert basic(run, handle)[1] == "image"
    assert [about(run, kind, handle, size) for kind, size in ((17, 1), (24, 4))] == [NOTHING] * 2 and about(run, 42, handle)[1] == "image"
    for kind in (2, 3, 4, 25, 30):
        run = known()
        ask(run, "NtSetInformationThread", handle, kind, OUT, 4)
        assert basic(run, handle) == NOTHING and asked(run, handle) == ()
        assert about(run, 24, handle) == (5, "image")
    run = known()
    ask(run, "NtSetInformationThread", 0x7C, 3, OUT, 4)  # another one
    assert basic(run, handle)[1] == "image"


def test_how_often_a_thread_of_the_image_is_suspended_is_not_read():
    run = known()
    ask(run, "NtSuspendThread", 0x40, OUT, choice="thread was running")
    assert about(run, SUSPENDED, 0x40) == (1, "assumed")
    assert basic(run, 0x40)[1] == "image"


def test_a_trace_that_begins_with_the_end_of_a_wait():
    for handle in (0x40, 0x43):
        run = known()
        kernel.process.waited_for(run.world, run.source, handle)
        assert basic(run, 0x5C) == basic(run, 0x40) == ((0, 0, 4320, 5001, 3, 8, -16), "assumed")
    run = known()
    for handle in (0x44, 0x58, 0):
        kernel.process.waited_for(run.world, run.source, handle)
    assert run.world.signals == {}
    kernel.process.waited_for(run.world, run.source, 0x4C)  # nothing is known about this thread
    assert ask(run, "NtWaitForSingleObject", 0x4C, 0, SECOND).status == 0 and basic(run, 0x4C) == NOTHING


# --- threads that the image has a handle to --------------------------------------------------------------

HELPER = {"pid": 4320, "tid": 5001, "teb": 0x304000, "cpus": (0, 3), "Priority": 8, "BasePriority": 6, "process": 8, "io": True, "flags": 1 << 18 | 5 << 12}
GONE = {"pid": 1000, "tid": 5002, "cpus": (1, 0xF0), "ended": 0xDEAD, "Priority": 8, "BasePriority": 8, "Saturation": -1, "process": 8}


def told(tmp_path, isf, image, *arguments):
    """(basis, detail, what was said) of the questions of each trace, see make_image.make_questions."""
    traces = []
    for trace in run(tmp_path, isf, image, "windows.thaw", *arguments):
        traces.append([])
        for row in [trace, *trace["__children"]]:  # a what-if trace begins with the call that is answered in another way
            if row["Call"] == "NtQueryInformationThread":
                traces[-1].append((row["Basis"], row["Detail"], []))
            elif row["Call"] == "NtClose":
                traces[-1][-1][2].append(int(row["Target"].split()[1].rstrip(">"), 16))
    return traces


@images
@every_table
@pytest.mark.parametrize("level", [0, 1, 2])
def test_what_the_kernel_knows_about_threads(tmp_path, isf, level):
    end = 0x400 << 9 * level
    opened = {0x30C: ("Thread", 0x1FFFFF, HELPER), 0x310: ("Thread", 0x800, GONE), end - 4: ("Event", 0x1FFFFF, None), 0x318: ("Thread", 0x100000, HELPER)}
    asked = [(-2, 0, 48), (0x30C, 0, 48), (0x310, 0, 48), (end - 4, 0, 48), (0x318, 0, 48), (0x31C, 0, 48), (end + 4, 0, 48)]
    asked += [(handle, kind, size) for handle in (-2, 0x30C) for kind, size in ((16, 4), (17, 1), (24, 4), (42, 4))]
    known = {"cpus": (0, 0xF), "Priority": 9, "BasePriority": 2, "flags": 1 << 2 | 3 << 12}
    base, ended = told(tmp_path, isf, make_image.make_questions(isf, asked, known=known, opened=opened, level=level), "--branches", "1")
    whole = lambda priority, relative: priority | (relative & 0xFFFFFFFF) << 32  # noqa: E731
    assert base[:3] == [
        ("image", "basic information: thread 5000 of process 4320 has not ended", [0x103, fakewin.TEB, 4320, 5000, 0xF, whole(9, 2)]),
        ("image", "basic information: thread 5001 of process 4320 has not ended", [0x103, 0x304000, 4320, 5001, 3, whole(8, -2)]),
        ("image", "basic information: thread 5002 of process 1000 ended with 0xdead", [0xDEAD, 0, 1000, 5002, 0xF0, whole(8, -16)]),
    ]
    assert [basis for basis, _, _ in base[3:7]] == ["image"] * 2 + ["unmodelled"] * 2  # no thread, no right, no such handles
    assert [(basis, values[0]) for basis, _, values in base[7:]] == [
        ("image", 0), ("image", 1), ("image", 3), ("image", 0), ("unmodelled", 0), ("image", 0), ("image", 5), ("image", 1)]  # fmt: skip
    assert ended[0] == ("forced", "thread has ended (asked by trace base)", [0, 0])  # the rest is as before


@images
@every_table
def test_a_thread_that_waited_for_the_end_of_another_one(tmp_path, isf):
    image = make_image.make_questions(isf, [(0x30C, 0, 48)], wait=0x30C, opened={0x30C: ("Thread", 0x1FFFFF, HELPER)})
    ((basis, detail, values),) = told(tmp_path, isf, image)[0]
    assert (basis, detail, values[0]) == ("assumed", "basic information: thread 5001 of process 4320 ended with 0x0", 0)


def kernel_objects(table=0x8000, **broken):
    """A kernel module with one page of handles, for 0x40 a thread.  ``broken``: what reading a structure gives instead."""
    header = SimpleNamespace(TypeIndex=3, Body=SimpleNamespace(cast=lambda name: SimpleNamespace(name=name)))
    found = {
        "_HANDLE_TABLE_ENTRY": SimpleNamespace(ObjectPointerBits=0x1000, GrantedAccessBits=0x40), "_OBJECT_HEADER": header,
        "unsigned long long": 0x5000, "_OBJECT_TYPE": SimpleNamespace(Name=SimpleNamespace(String="Thread")), **broken}  # fmt: skip
    asked = []

    def read(name, offset, absolute=False):
        asked.append((name, offset))
        assert len(asked) < 20, "goes on for ever"
        if found[name] is None:
            raise InvalidAddressException("primary", offset, "paged out")
        return found[name]

    kernel = SimpleNamespace(object=read, has_symbol=lambda name: False, get_symbol=lambda name: SimpleNamespace(address=0x1000))
    process = SimpleNamespace(ObjectTable=SimpleNamespace(TableCode=table))
    return kernel, process, asked


def opened_handle(monkeypatch, value, table=0x8000, **broken):
    monkeypatch.setattr(thaw, "source", source, raising=False)  # outside of Volatility it is not found
    kernel, process, asked = kernel_objects(table, **broken)
    parts = {"_about": lambda thread: None, "_name": thaw.Thaw._name, "_kind": thaw.Thaw._kind}
    self = SimpleNamespace(context=SimpleNamespace(modules={"k": kernel}), config={"kernel": "k"}, **parts)
    return thaw.Thaw._opened(self, process, value), [offset for name, offset in asked]


def test_a_handle_table_that_is_damaged(monkeypatch):
    """What cannot be read, or is no handle, is not known.  Nothing goes on for ever."""
    known, asked = opened_handle(monkeypatch, 0x40)
    assert (known.kind, known.access, known.thread) == ("thread", 0x40, None) and asked[0] == 0x8000 + 0x100
    assert [opened_handle(monkeypatch, value) for value in (0, 0x400, 0x404, 1 << 40)] == [(None, [])] * 4
    for name in ("_HANDLE_TABLE_ENTRY", "_OBJECT_HEADER", "_OBJECT_TYPE", "unsigned long long"):
        assert opened_handle(monkeypatch, 0x40, **{name: None})[0] is None
    assert opened_handle(monkeypatch, 0x40, _HANDLE_TABLE_ENTRY=SimpleNamespace())[0] is None  # an older version of Windows
    assert len(opened_handle(monkeypatch, 0x1C0C, table=0x8007)[1]) < 20  # seven levels are more than Windows ever has


class Gone:
    """A structure in memory that is not in the image."""

    def __getattr__(self, name):
        raise InvalidAddressException("primary", 0x1000, "paged out")


def thread_object(**changed):
    """A thread as the kernel of Windows 11 has it."""
    tcb = {"UserAffinity": SimpleNamespace(Count=2, StaticBitmap=[3, 0xF0]), "UserAffinityPrimaryGroup": 0, "Saturation": 0, "BasePriority": 9, "Priority": 10,
           "Process": SimpleNamespace(BasePriority=8), "Header": SimpleNamespace(SignalState=0), "Teb": 0x1000, **changed}  # fmt: skip
    ids = SimpleNamespace(UniqueProcess=4, UniqueThread=8)
    links = SimpleNamespace(Flink=0xFFFFA00000001000, vol=SimpleNamespace(offset=0xA00000001000))
    return SimpleNamespace(Tcb=SimpleNamespace(**tcb, has_member=tcb.__contains__), Cid=ids, IrpList=links, ExitStatus=-1, has_member=lambda name: False)


def test_a_thread_that_is_damaged(monkeypatch):
    monkeypatch.setattr(thaw, "source", source, raising=False)
    assert thaw.Thaw._about(thread_object()) == source.ThreadFacts(4, 8, 0x1000, None, 3, 10, 1, {16: 0})
    assert thaw.Thaw._about(thread_object(Header=SimpleNamespace(SignalState=1))).status == 0xFFFFFFFF
    assert [thaw.Thaw._about(thread_object(UserAffinityPrimaryGroup=group)).affinity for group in (1, 2)] == [0xF0, 0]
    assert thaw.Thaw._about(thread_object(UserAffinityPrimaryGroup=2, UserAffinity=SimpleNamespace(Count=99, StaticBitmap=[1]))) is None
    assert thaw.Thaw._about(thread_object(UserAffinity=SimpleNamespace())) is None


def test_the_priority_of_a_process(monkeypatch):
    more = {"InheritedFromUniqueProcessId": 0, "ImageFileName": "", "Peb": 0, "add_process_layer": lambda: "p", "get_is_wow64": lambda: False}
    processes = [SimpleNamespace(UniqueProcessId=4, Pcb=SimpleNamespace(BasePriority=13), **more), SimpleNamespace(UniqueProcessId=8, Pcb=Gone(), **more)]
    layers = {"p": SimpleNamespace(config={"memory_layer": "m"}), "m": None}
    monkeypatch.setattr(thaw, "source", source, raising=False)
    monkeypatch.setattr(thaw.utility, "array_to_string", lambda *_, **__: "a.exe")
    monkeypatch.setattr(thaw, "VolatilitySource", lambda *_, **known: SimpleNamespace(**known))
    monkeypatch.setattr(thaw.Thaw, "context", SimpleNamespace(layers=layers), raising=False)
    monkeypatch.setattr(thaw.Thaw, "_regions", lambda *_: [])
    monkeypatch.setattr(thaw.Thaw, "_pte_mask", lambda *_: 0)
    known = thaw.Thaw._load(thaw.Thaw.__new__(thaw.Thaw), processes[0], processes).processes
    assert [(process.pid, process.priority) for process in known] == [(4, 13), (8, 8)]


def test_the_thread_that_has_a_teb(monkeypatch):
    found = [thread_object(Teb=0), SimpleNamespace(Tcb=Gone()), thread_object(), thread_object(Teb=0x3000, Priority=4)]
    monkeypatch.setattr(thaw, "source", source, raising=False)
    monkeypatch.setattr(thaw.threads.Threads, "list_threads", lambda *_: found)
    self = SimpleNamespace(context=None, config={"kernel": "k"}, _about=thaw.Thaw._about)
    known = [thaw.Thaw._own_thread(self, None, teb) for teb in (0x1000, 0x3000, 0x5000, 0)]
    assert [one and one.priority for one in known] == [10, 4, None, None]


def warnings(tmp_path, image, *arguments):
    """What the plugin says about the image besides its rows."""
    assert run(tmp_path, TABLES[-1], image, "windows.thaw", *arguments) == []
    done = subprocess.run(["vol", "-q", "--offline", "--cache-path", tmp_path / "cache", "-p", PLUGINS, "-s", tmp_path / "symbols",
                           "-f", tmp_path / "image.raw", "windows.thaw", *arguments], capture_output=True, text=True, timeout=300)  # fmt: skip
    return [line.split(": ", 1)[1] for line in done.stderr.splitlines() if "plugins.windows.thaw: " in line and "Thread pool" not in line]


@images
def test_what_cannot_be_found_is_said(tmp_path):
    image, _ = make_image.make(TABLES[-1])
    empty = "Process 1000 has no thread to trace: they have ended, or only run in the kernel"
    assert warnings(tmp_path, image, "--pid", "77", "1000", "88") == [empty, "There is no process 77 in the image", "There is no process 88 in the image"]
    assert warnings(tmp_path, image, "--tid", "77") == ["There is no thread 77 in the processes that were looked at"]
    assert warnings(tmp_path, image, "--pid", "1000", "--entry", "4096") == ["Process 1000 has no thread that the code at 0x1000 could borrow"]
    assert warnings(tmp_path, image, "--pid", "1000") == [empty]
    assert warnings(tmp_path, image, "--pid", "1000", "--tid", "77") == ["There is no thread 77 in the processes that were looked at"]
    image, _ = make_image.make(TABLES[-1], file="\\demo.exe")  # nothing is hidden
    said = "1 thread(s) run code from files on the disk, as far as is known, and are not traced.  To trace one of them, use --tid"
    assert warnings(tmp_path, image, "--pid", "4320") == [f"Process 4320: {said}"]
    assert warnings(tmp_path, image) == []


# --- page tables that are not in use ---------------------------------------------------------------------


@pytest.mark.parametrize("table, expected", [(0x4067, b"right"), (0x4880, None), (0x4800, b"right"), (0xE7, b"wrong")], ids=["in use", "not in use", "not misread", "2 MB"])
def test_a_page_table_that_was_taken_from_the_process(monkeypatch, table, expected):
    """For Volatility, 0x4880 is a page of 2 MB at the start of the memory, though it is not even valid."""
    from volatility3.framework import contexts
    from volatility3.framework.layers import intel, physical

    monkeypatch.setattr(thaw, "source", source, raising=False)  # outside of Volatility it is not found
    memory, address = bytearray(0x200000), 0x7FFA10005000
    for place, value in {0x1000 + (address >> 39 & 511) * 8: 0x2067, 0x2000 + (address >> 30 & 511) * 8: 0x3067,
                         0x3000 + (address >> 21 & 511) * 8: table, 0x4000 + 5 * 8: 0x6067}.items():  # fmt: skip
        memory[place : place + 8] = value.to_bytes(8, "little")
    memory[0x5000:0x5005], memory[0x6000:0x6005] = b"wrong", b"right"
    context = contexts.Context()
    context.add_layer(physical.BufferDataLayer(context, "test.memory", "memory", bytes(memory)))
    context.config["test.layer.memory_layer"], context.config["test.layer.page_map_offset"] = "memory", 0x1000
    layer = intel.WindowsIntel32e(context, "test.layer", "layer")
    assert table != 0x4880 or layer.read(address, 5) == b"wrong"  # else this is no longer necessary
    known = {"pid": 4, "ppid": 0, "peb": 0, "modules": [source.Module(0x7FFA10000000, 0x10000, "a.dll")], "processes": []}
    image = [source.Region(0x7FFA10000000, 0x7FFA10010000, "PAGE_EXECUTE_WRITECOPY", False, "a.dll")]
    nothing = lambda *_: None  # noqa: E731
    both = type("Both", (thaw.VolatilitySource, source.Source), {})  # as inside of Volatility
    itself = both(layer, None, None, nothing, nothing, nothing, regions=image, **known)
    itself._read_only[0x7FFA10000000] = [(0x7FFA10000000, 0x7FFA10010000)]
    itself._shared[0x7FFA10000000] = []
    data, state = itself.load_page(address)
    assert (data and data[:5], state) == ((expected, source.PRESENT) if expected else (None, source.SWAPPED))
    image[0].private, itself.modules = True, []
    assert itself.load_page(address)[1] == (source.PRESENT if expected else source.SWAPPED)  # nobody knows whether it was ever written to
    itself._shared[0x7FFA10000000] = [layer]  # as if this were another process that has the page
    assert (itself._borrow(known["modules"][0], address) or b"")[:5] == (expected or b"") and itself.borrowed == bool(expected)


# --- threads that cannot be run ------------------------------------------------------------------------------


@pytest.mark.parametrize("asked", [{}, {"pid": [4320]}, {"tid": 5000}, {"tid": 5001}])
def test_why_a_thread_cannot_be_run(plugin, caplog, asked):  # noqa: F811
    """The reason, if somebody asked for the thread or its process, else only how many there are."""
    src, _ = low_process()
    self, thread = plugin(src, begin=INJECTED)
    self.config.update(asked)
    reasons = [["its registers were on a CPU, and 32-bit code cannot be started without the registers"], []]
    assert list(self._find(None, src)) == []
    thread.Tcb.State = 4
    reasons[1] = ["it has ended"] if asked == {"tid": 5000} else []
    assert list(self._find(None, src)) == []
    told = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    if not asked or asked == {"tid": 5001}:
        assert told == [] and (self._unable, self._met) == ((0, False) if asked else (1, True))
    else:
        assert told == [f"Thread 5000 of process 4320 cannot be run: {reason}" for reason in sum(reasons, [])] and self._unable == 0


@pytest.mark.parametrize("asked, told", [({}, []), ({"pid": [4320]}, []), ({"tid": 5000}, ["Thread 5000 of process 4320 cannot be run: it only runs in the kernel"])])
def test_a_thread_of_the_kernel_is_not_an_ordinary_one(plugin, caplog, asked, told):  # noqa: F811
    """Nobody looked at its code, so nothing is said about that."""
    src = fakewin.FakeProcess(b"\xc3")
    self, thread = plugin(src, begin=0xFFFFF80000001000)
    thread.Tcb.SystemThread = 1
    self.config.update(asked)
    assert list(self._find(None, src)) == [] and (self._ordinary, self._unable, self._told) == (0, 0, bool(told))
    assert [r.getMessage() for r in caplog.records if r.levelname == "WARNING"] == told


def test_32bit_code_that_is_not_reached(plugin, caplog):  # noqa: F811
    src, regs = low_process()
    self, _ = plugin(src, tid=5000, begin=INJECTED)
    self._user_registers = lambda *_: ({"rip": 0x12340000, "rsp": STACK + 0x8000}, "all registers recovered")
    self.config["fresh"] = True
    assert list(self._find(None, src)) == []
    (told,) = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert told.startswith("Thread 5000 of process 4320 cannot be run: it does not get back to its 32-bit code: 0x12340000 ")


def test_way_to_32bit_code_keeps_no_memory(plugin, monkeypatch):  # noqa: F811
    """But what the 64-bit side wrote on the way stays."""
    process, regs, after_call = wow64("nop\nret 4", only_process=True)
    src, stack = process.source, regs["rsp"] - 0x100
    page = bytearray(src.data[stack & ~0xFFF])
    struct.pack_into("<I", page, stack & 0xFFF, INJECTED + 1)  # where the system call returns to
    src.data[stack & ~0xFFF] = bytes(page)
    self, thread = plugin(src, tid=5000, begin=INJECTED)
    self._user_registers = lambda *_: ({**regs, "rip": after_call, "r12": stack}, "all registers recovered")
    counts = fakewin.count_pages(monkeypatch)
    state = self._start_state(thread, src, INJECTED)
    assert max(counts) > counts[-1] == 0
    assert struct.pack("<I", INJECTED + 1) in state.pages[after_call & ~0xFFF]


def test_thread_whose_kernel_memory_is_not_there(plugin, caplog):  # noqa: F811
    src = fakewin.FakeProcess(b"\xc3")
    self, thread = plugin(src)
    thread.vol = SimpleNamespace(offset=0x1000)
    thread.Tcb = Gone()
    assert list(self._find(None, src)) == [] and self._unable == 1
    self.config["pid"] = [4320]
    assert list(self._find(None, src)) == []
    thread.Cid = Gone()
    assert list(self._find(None, src)) == []
    self.config["tid"] = 5000  # nobody knows whether it is this one
    assert list(self._find(None, src)) == []
    told = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    reason = "what the kernel knows about it is not in the image"
    assert told == [f"Thread {tid} of process 4320 cannot be run: {reason}" for tid in (5000, 0)]


def test_a_callback_borrows_the_next_thread_if_one_cannot_be_used(plugin):  # noqa: F811
    src = fakewin.FakeProcess(b"\xc3")
    self, thread = plugin(src)
    self._waiting_threads = lambda process: ["first", "second", "third"]

    def start(thread, src, entry):
        if thread != "second":
            raise thaw.CannotRun(thread)
        return engine.State(src.start())

    self._start_state = start
    found = SimpleNamespace(callback=INJECTED, arguments=[None, 7])
    assert self._callback_state(None, src, found).regs["rdx"] == 7
    self._waiting_threads = lambda process: ["first", "third"]
    assert self._callback_state(None, src, found) is None


EMPTY = "Process 4 has no thread to trace: they have ended, or only run in the kernel"
ORDINARY = "Process 4: 2 thread(s) run code from files on the disk, as far as is known, and are not traced.  To trace one of them, use --tid"


@pytest.mark.parametrize("config, met, unable, told", [
    ({}, False, 0, []), ({}, False, 3, ["3 thread(s) cannot be run.  With --pid or --tid, the reason is shown"]),
    ({"tid": 5000}, True, 0, []), ({"tid": 5000}, False, 0, ["There is no thread 5000 in the processes that were looked at"]),
    ({"pid": [4]}, True, 0, [EMPTY]), ({"pid": [8]}, False, 0, ["Process 8 skipped: a reason"]), ({"pid": [4, 5]}, True, 0, [EMPTY, "There is no process 5 in the image"]),
    ({"pid": [4, 12], "told": 4}, True, 0, [EMPTY.replace("4", "12", 1)]), ({"pid": [4], "tid": 5000}, True, 0, []), ({"pid": [4], "entry": 4096}, True, 0, []), ({"pid": [4], "rows": [5]}, True, 0, []),
    ({"ordinary": 2}, False, 0, []), ({"ordinary": 2, "pid": [4, 12]}, False, 0, [ORDINARY, ORDINARY.replace("4", "12", 1)]),
    ({"ordinary": 2, "pid": [4], "rows": [5]}, False, 0, []),
])  # fmt: skip
def test_what_is_said_at_the_end(monkeypatch, caplog, config, met, unable, told):
    def load(self, process, processes):
        if process.UniqueProcessId == 8:
            raise AttributeError("a reason")
        return SimpleNamespace(borrowed=0)

    def find(self, process, src):
        self._met, self._unable, self._told = met, unable, self._told or process.UniqueProcessId == config.get("told")
        self._ordinary += config.get("ordinary", 0)
        return [(tid, "a state", None) for tid in config.get("rows", ())]

    monkeypatch.setattr(thaw, "MISSING", "")
    monkeypatch.setattr(thaw, "engine", engine, raising=False)
    monkeypatch.setattr(thaw.symbols, "symbol_table_is_64bit", lambda **_: True)
    processes = [SimpleNamespace(UniqueProcessId=n, ImageFileName=SimpleNamespace(cast=lambda *_, **__: "")) for n in (4, 8, 12)]
    monkeypatch.setattr(thaw.pslist.PsList, "list_processes", lambda *_: processes)
    monkeypatch.setattr(thaw.utility, "array_to_string", lambda *_, **__: "a.exe")
    monkeypatch.setattr(thaw.Thaw, "config", {"kernel": "k", "budget": 1, "branches": 0, "depth": 0, **config}, raising=False)
    monkeypatch.setattr(thaw.Thaw, "context", SimpleNamespace(modules={"k": SimpleNamespace(symbol_table_name="k")}), raising=False)
    monkeypatch.setattr(thaw, "explore", SimpleNamespace(explore=lambda *_: [SimpleNamespace(final=None, assumed_zero=0)]), raising=False)
    shared = SimpleNamespace(table=SimpleNamespace(notes=[], inferred=[]), waiting_in=lambda state: None)
    for name, stand_in in {"_load": load, "_find": find, "_rows": lambda *_: [], "_shared": lambda *_: shared, "_find_registered": lambda *_: []}.items():
        monkeypatch.setattr(thaw.Thaw, name, stand_in)
    self = thaw.Thaw.__new__(thaw.Thaw)
    self._progress_callback = None
    assert list(self._generator()) == []
    assert [r.getMessage() for r in caplog.records if r.levelname == "WARNING"] == told
