"""Threads with an exception that their program did not handle: Windows reports the error, and then ends the process."""
import struct
from types import SimpleNamespace

import fakewin
import pytest
import winimage
from fakewin import CONTEXT, INJECTED, KERNEL32, STACK, TEB
from test_plugin import TABLES, run
from test_running import low_process, plugin  # noqa: F401
from test_suspended import every_table, images
from thawcore import engine
from thawcore.source import Region
from volatility3.framework.exceptions import SymbolError

UNHANDLED, LOST = "the program did not handle the exception", "the record of the exception is not in the image"
HERE, LIBRARY, BACK = INJECTED + 0x10, KERNEL32 + 0x1000, INJECTED + 0x15

# --- with Volatility -------------------------------------------------------------------------------------


def image(isf, record=(0xC0000005, HERE, 2, 0, 8), rip=HERE, begin=INJECTED, caller=0, number=0x174, handled=False, reported=True):
    """A thread that began at ``begin`` and crashed at ``rip``, in a function that ``caller`` called.

    ``record``: code, address, number of parameters and two of them, None if it is not in the image.  ``number``: of the
    system call it is in, where 0x174 is NtRaiseException.  ``reported``: the kernel waits for the answer to its report,
    which it sent with a system call of its own."""
    src = fakewin.FakeProcess(bytes(0x10) + b"\xe8" + bytes(0x2F))
    regs = {**dict.fromkeys(engine.REGISTERS, 0), **src.start(), "rip": rip}
    page, place = bytearray(src.data[regs["rsp"] & ~0xFFF]), regs["rsp"] - 0x208
    struct.pack_into("<Q", page, regs["rsp"] & 0xFFF, caller)
    struct.pack_into("<I12xQI4x2Q", page, place & 0xFFF, *record or (0,) * 5)
    src.data[regs["rsp"] & ~0xFFF] = bytes(page)
    known = {"SystemCallNumber": number, "FirstArgument": place if record else 0x1000}
    if reported:
        known.update(TrapFrame=winimage.KUSER, WaitReason=17)  # this is no trap frame of the user
    regs.update(start=begin, tid=5000, suspended="waiting" if reported else None, kernel=known, raised={"number": 0x174, "handled": handled})
    return winimage.build(isf, [(src, "demo.exe", {})], regs)


def rows(folder, isf=TABLES[-1:], options=(), **changes):
    """(call, target, detail) of the first row and the events of each trace."""
    (isf,) = isf
    found = run(folder, isf, image(isf, **changes), "windows.thaw", *options)
    return [((row["Call"], row["Target"], row["Detail"]), [(event["Type"], event["Call"]) for event in row["__children"]]) for row in found]


@images
@every_table
@pytest.mark.parametrize("reported", [True, False])
def test_crash_in_hidden_code(tmp_path, isf, reported):
    """Nothing is run: where the thread was, the same exception would come again."""
    what = f"called from {HERE:#x}, exception 0xc0000005 reading 0x8"
    assert rows(tmp_path, [isf], reported=reported) == [(("crashed", hex(HERE), what), [("stop", UNHANDLED)])]


@images
@pytest.mark.parametrize("caller", [BACK, BACK + 1])
def test_crash_in_a_library(tmp_path, caller):
    """Who called it is on the stack, and the frame at the bottom of the kernel stack says where that is."""
    found = rows(tmp_path, record=(0xC0000374, LIBRARY + 4, 1, 0, 0), rip=LIBRARY, begin=LIBRARY, caller=caller)
    row = "crashed", "kernel32.dll+0x1004", f"called from {BACK:#x}, exception 0xc0000374"
    assert found == ([(row, [("stop", UNHANDLED)])] if caller == BACK else [])


@images
@pytest.mark.parametrize("reported", [True, False])
@pytest.mark.parametrize("wrong", [0, 0x123, 0xFFFFF80000001000])
def test_jump_to_a_wrong_address(tmp_path, wrong, reported):
    """Hidden code that calls a function it did not find, for example.  Nothing but the stack tells who called."""
    found = rows(tmp_path, record=(0xC0000005, wrong, 2, 8, wrong), rip=wrong, begin=LIBRARY, caller=BACK, reported=reported)
    assert found == [(("crashed", hex(wrong), f"called from {BACK:#x}, exception 0xc0000005 executing {wrong:#x}"), [("stop", UNHANDLED)])]


@images
@pytest.mark.parametrize("options", [["--tid", "5000"], ["--pid", "4320"], []])
def test_crash_that_somebody_asked_for(tmp_path, options):
    found = rows(tmp_path, options=options, record=(0xC0000005, LIBRARY, 2, 1, 0), rip=LIBRARY, begin=LIBRARY)
    row = "crashed", "kernel32.dll+0x1000", "exception 0xc0000005 writing 0x0"
    assert found == ([(row, [("stop", UNHANDLED)])] if options else [])


@images
def test_record_that_is_not_in_the_image(tmp_path):
    """The registers still tell where it was."""
    what = f"called from {HERE:#x}, {LOST}"
    assert rows(tmp_path, record=None) == [(("crashed", hex(HERE), what), [("stop", UNHANDLED)])]


@images
@pytest.mark.parametrize("changes", [{"handled": True}, {"number": 0x173}])
def test_thread_that_goes_on(tmp_path, changes):
    """The first one to be told is a debugger, and it may handle the exception.  Other threads are in other system calls."""
    ((first, _),) = rows(tmp_path, reported=False, options=["--branches", "0"], **changes)
    assert first[:2] == ("resume", hex(HERE))


@images
def test_crashed_thread_from_its_start(tmp_path):
    ((first, _),) = rows(tmp_path, options=["--fresh", "--branches", "0"])
    assert first == ("start", hex(INJECTED), "start address, unknown argument")


# --- what is known about the exception -------------------------------------------------------------------


@pytest.fixture
def crash(plugin):  # noqa: F811
    """The plugin, for a thread that waits in system call 7, which is NtRaiseException here."""

    def make(src, record=(0xC0000005, HERE, 2, 0, 8), lacks="", regs=None, crashed=1, state=5, **options):
        def symbol(name):
            if name == lacks:
                raise SymbolError(name, "k", "")
            return {"KiServiceTable": 0x10000, "NtRaiseException": 0xFB00}[name]

        self, thread = plugin(src, begin=LIBRARY, **options)
        services = {("long", 0x10000 + 4 * 6): 0x5002, ("long", 0x10000 + 4 * 7): -0x4FFE}  # below the table.  The last bits count arguments
        read = lambda kind, offset, absolute: services[kind, offset]  # noqa: E731
        self.context.modules["k"] = SimpleNamespace(get_absolute_symbol_address=symbol, object=read)
        self._user_registers = lambda *_: (regs, "it has no user mode trap frame")
        src.data[CONTEXT] = struct.pack("<I12xQI4x2Q", *record or (0,) * 5).ljust(4096, b"\0")
        if crashed is not None:
            thread.owning_process = lambda: SimpleNamespace(Crashed=crashed)
        vars(thread.Tcb).update(State=state, SystemCallNumber=0x50007, FirstArgument=CONTEXT if record else 0x1000)
        return self, thread

    return make


def seen(self, src):
    return [(tid, state, first.name, first.target, first.detail) for tid, state, first in self._find(None, src)]


@pytest.mark.parametrize("record, expected", [
    ((0xC0000005, HERE, 2, 1, 0xFFFFFFFF), "exception 0xc0000005 writing 0xffffffff"),
    ((0xC0000005, HERE, 2, 8, HERE), f"exception 0xc0000005 executing {HERE:#x}"),
    ((0xC0000005, HERE, 2, 2, 0), "exception 0xc0000005 accessing 0x0"),
    ((0xC0000006, HERE, 3, 0, 0x7000), "exception 0xc0000006 reading 0x7000"),
    ((0xC0000005, HERE, 1, 0, 8), "exception 0xc0000005"), ((0xE06D7363, HERE, 4, 0, 8), "exception 0xe06d7363"),
])  # fmt: skip
def test_what_happened(crash, record, expected):
    """The record is enough, for example if the kernel stack is not in the image."""
    src = fakewin.FakeProcess(bytes(64))
    self, _ = crash(src, record)
    assert seen(self, src) == [(5000, None, "crashed", hex(HERE), f"called from {HERE:#x}, {expected}")]


@pytest.mark.parametrize("changes", [
    {"crashed": 0}, {"crashed": None}, {"lacks": "KiServiceTable"}, {"lacks": "NtRaiseException"}, {"state": 2},
])  # fmt: skip
def test_nothing_is_known_about_a_crash(crash, changes):
    """The kernel does not say that there was one, or the thread is on a CPU, and nobody knows what it does there."""
    src = fakewin.FakeProcess(bytes(64))
    self, thread = crash(src, **changes)
    assert self._crash(thread, src) is None and seen(self, src) == []


def of_32_bits(rip, caller=0):
    """A process whose thread has 32-bit code at ``rip``, in a function that ``caller`` called."""
    src, _ = low_process()
    memory = bytearray(4096)
    struct.pack_into("<Q", memory, 0x488, TEB + 0x1800)  # TlsSlots[1]
    struct.pack_into("<I", memory, 0x700, caller)
    struct.pack_into("<H", memory, 0x802, 0x14C)
    struct.pack_into("<I8xI", memory, 0x804 + 0xB8, rip, TEB + 0x1700)
    src.add_region(Region(TEB + 0x1000, TEB + 0x2000, "PAGE_READWRITE"), bytes(memory))
    code = bytearray(src.data[INJECTED])
    code[0x40:0x45] = b"\xe8" + bytes(4)
    src.data[INJECTED] = bytes(code)
    return src


def test_crash_of_a_32_bit_program(crash):
    """The kernel has nothing or the registers of the 64-bit side, but the 64-bit side knows where the 32-bit code was."""
    nothing, library, caller = "exception 0xc0000005 reading 0x8", 0x77001000, INJECTED + 0x45
    regs = {"rip": LIBRARY, "rsp": STACK}
    for src, options, target, detail in (
        (of_32_bits(HERE), {}, hex(HERE), f"called from {HERE:#x}, {nothing}"),
        (of_32_bits(HERE), {"record": None, "regs": regs}, hex(HERE), f"called from {HERE:#x}, {LOST}"),
        (of_32_bits(library, caller), {"record": (0xC0000005, library, 2, 0, 8)}, "wow64cpu.dll+0x1000", f"called from {caller:#x}, {nothing}"),
        (of_32_bits(0, caller), {"record": (0xC0000005, LIBRARY, 2, 0, 0)}, "0x0", f"called from {caller:#x}, exception 0xc0000005 reading 0x0"),
    ):  # fmt: skip
        self, _ = crash(src, **options)
        assert seen(self, src) == [(5000, None, "crashed", target, detail)]


def test_crash_that_left_nothing(crash, caplog):
    src, _ = low_process()
    self, _ = crash(src, record=None, regs={"rip": LIBRARY, "rsp": STACK})
    self.config["pid"] = [4320]
    assert seen(self, src) == []
    assert caplog.messages == ["Thread 5000 of process 4320 cannot be run: it has crashed, and where that was is not in the image"]
