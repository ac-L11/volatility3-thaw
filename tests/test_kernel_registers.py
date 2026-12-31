"""Threads inside a system call that wait for nothing but a CPU, or that a CPU was working on when the image was taken."""
import json
import lzma
from types import SimpleNamespace

import fakewin
import make_image
import pytest
import winimage
from test_plugin import TABLES, run
from test_running import KERNEL, cpu, plugin  # noqa: F401
from test_suspended import SHARED_IN_KERNEL, START, behaviour, every_table, images, thaw

ON_A_CPU = "its registers were on a CPU"
ALL = "all registers recovered"


@images
@every_table
@pytest.mark.parametrize("state", [1, 3, 7])  # Ready, Standby, DeferredReady
def test_thread_that_waits_for_a_cpu(tmp_path, isf, state):
    """The same as if it still waited for the end of its system call."""
    plain, rows = thaw(tmp_path / "plain", isf), thaw(tmp_path, isf, State=state)
    assert rows[0]["Detail"] == plain[0]["Detail"] and rows[0]["Detail"].endswith(", " + ALL)
    assert len(rows) == 2 and behaviour(rows) == behaviour(plain)


@images
@pytest.mark.parametrize("state", [3, 5])
def test_cpu_has_not_left_the_thread(tmp_path, state):
    """The place where its registers will be still has those of the last time."""
    assert thaw(tmp_path, TABLES[-1], State=state, Running=1)[0]["Detail"].endswith(", r12-r15 unknown")


@images
def test_symbols_without_the_flag(tmp_path):
    """Then only the state says whether a CPU has the thread."""
    table = json.load(lzma.open(TABLES[-1]))
    del table["user_types"]["_KTHREAD"]["fields"]["Running"]
    assert thaw(tmp_path, TABLES[-1], table, State=3)[0]["Detail"].endswith(", " + ALL)


def working(isf, **kernel):
    """(memory, note of the CPU) for a CPU in the middle of the system call of the thread."""
    memory, regs = make_image.make(isf, **{"State": 2, "Running": 1, "KernelStack": 0, **kernel})
    note = cpu(**{**KERNEL, **regs["cpu"]})
    for index in range(7, 16):  # nobody saved these
        note.fxsave.xmm[2 * index], note.fxsave.xmm[2 * index + 1] = (regs[f"ymm{index}"] >> shift & (1 << 64) - 1 for shift in (0, 64))
    return memory, note


@images
@every_table
def test_cpu_works_on_a_system_call(tmp_path, isf):
    memory, note = working(isf)
    plain = thaw(tmp_path / "plain", isf)
    rows = run(tmp_path, isf, winimage.core_dump(memory, [bytes(cpu(**KERNEL)), bytes(note)]), "windows.thaw")
    assert rows[0]["Detail"] == plain[0]["Detail"].replace(ALL, "in a system call on CPU 1, " + ALL) != plain[0]["Detail"]
    assert len(rows) == 2 and behaviour(rows) == behaviour(plain)


@images
@pytest.mark.parametrize("notes, kernel", [
    (lambda note: [], {}),  # an image without registers
    (lambda note: [note, note], {}),
    (lambda note: [cpu(**{**KERNEL, "rip": note.rip, "rsp": note.rsp + 0x8000})], {}),  # works on another thread
    (lambda note: [cpu(**{**KERNEL, "rip": note.rip + 0x8000, "rsp": note.rsp})], {}),  # in code that leads nowhere
    (lambda note: [note], {"TrapFrame": SHARED_IN_KERNEL}),  # the kernel called itself
])  # fmt: skip
def test_no_way_back_from_the_cpu(tmp_path, notes, kernel):
    """The trap frame is there, but nobody can tell whether it is that of a system call that is over."""
    memory, note = working(TABLES[-1], **kernel)
    image = winimage.core_dump(memory, list(map(bytes, notes(note)))) if notes(note) else memory
    base = run(tmp_path, TABLES[-1], image, "windows.thaw")[0]
    assert (base["Call"], base["Detail"]) == ("start", START + ON_A_CPU)


@images
def test_unwind_data_that_is_damaged(tmp_path):
    """The last unwind code of the function that waits needs another one behind it.  The thread is still shown."""
    image, _ = make_image.make(TABLES[-1])
    _, good = winimage.kernel_unwind_data(0, 0)
    assert image.count(good) == 1
    base = run(tmp_path, TABLES[-1], image.replace(good, good[:-1] + b"\x34"), "windows.thaw")[0]
    assert base["Detail"].startswith("waiting in NtDelayExecution, ") and base["Detail"].endswith(", r12-r15 unknown")


@pytest.mark.parametrize("changed, expected", [
    ({}, 1), ({"rsp": 0xFFFFD00000001000}, 1), ({"rsp": 0xFFFFD00000007000}, 0), ({"rsp": 0xFFFFD00000000FF8}, 0), ({"code": 0x33}, 0),
])  # fmt: skip
def test_which_cpu_works_on_the_thread(plugin, changed, expected):  # noqa: F811
    self, thread = plugin(fakewin.FakeProcess(b"\xc3"), cpu(**KERNEL), cpu(**{**KERNEL, "rsp": 0xFFFFD00000006FF8, "r12": 0x1234, **changed}))
    asked, quality = [], ALL
    self._read_registers = lambda thread, src, cpu: asked.append(cpu.number) or ({"r12": cpu.regs["r12"]}, quality)
    src = fakewin.FakeProcess(b"\xc3")
    src._layer = SimpleNamespace(config={"page_map_offset": 0})
    found = {"r12": 0x1234}, "in a system call on CPU 1, " + ALL
    assert self._registers_on_cpu(thread, src) == (found if expected else (None, ON_A_CPU))
    assert asked == [1] * expected
    quality = "r12-r15 unknown"
    assert self._registers_on_cpu(thread, src) == (None, ON_A_CPU)
