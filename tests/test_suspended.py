"""Threads that were suspended: Windows still has their registers, but its pointer to them is gone."""
import json
import lzma
from types import SimpleNamespace

import fakewin
import make_image
import pytest
from fakewin import INJECTED, KERNEL32, STACK
from test_plugin import TABLES, changed_symbols, run
from test_running import low_process, plugin  # noqa: F401
from thawcore import engine, unwind

SHARED_IN_KERNEL = 0xFFFFF78000000000  # memory that is there, but is no trap frame
START = "start address, unknown argument; "

# --- with Volatility -------------------------------------------------------------------------------------

images = pytest.mark.skipif(not TABLES, reason="THAW_ISF missing")
every_table = pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])


def thaw(folder, isf, table=None, **options):
    image, _ = make_image.make(isf, **options)
    if table:
        isf, image = changed_symbols(folder, table, image)
    return run(folder, isf, image, "windows.thaw")


def behaviour(rows):
    return [(r["Trace"], r["Call"], r["Target"], r["Result"], r["Basis"], behaviour(r["__children"])) for r in rows]


@images
@every_table
@pytest.mark.parametrize("suspended", ["waiting", "larger"])
def test_suspended_while_it_waits(tmp_path, isf, suspended):
    """Everything is as if the thread were only waiting: its registers, and the answer to its call."""
    plain, rows = thaw(tmp_path / "plain", isf), thaw(tmp_path, isf, suspended=suspended)
    assert rows[0]["Detail"].startswith("waiting in NtDelayExecution, ") and "all registers recovered" in rows[0]["Detail"]
    assert rows[0]["Detail"] == plain[0]["Detail"] + ", suspended"
    assert len(rows) == 2 and behaviour(rows) == behaviour(plain)


@images
@every_table
def test_suspended_before_it_ran(tmp_path, isf):
    """It begins in the library that calls its function, and has the argument."""
    base, branch = thaw(tmp_path, isf, suspended="new")
    assert (base["Call"], base["Target"], base["Detail"]) == ("resume", "kernel32.dll+0x1030", "rbx, rsi, rdi, r12-r15 unknown, suspended")
    calls = [c["Call"] for c in branch["__children"] if c["Type"] == "syscall"]
    assert calls[:4] == ["NtReadFile", "NtClose", "NtAllocateVirtualMemory", "NtProtectVirtualMemory"]


@images
def test_suspended_in_the_middle_of_kernel_code(tmp_path):
    """The kernel stack leads to values for all registers, but nobody can tell whether they are the right ones."""
    rows = thaw(tmp_path, TABLES[-1], suspended="waiting", TrapFrame=SHARED_IN_KERNEL)
    assert rows[0]["Detail"].startswith("waiting in NtDelayExecution, ") and rows[0]["Detail"].endswith(", r12-r15 unknown, suspended")


@images
@pytest.mark.parametrize("stack, reason", [
    (0, "its kernel stack is not in the image"), (1, "its kernel stack is not in the image"),
    ((1 << 64) - 1, "its kernel stack is not in the image"), (STACK, "its kernel stack is not in the image"),
    (SHARED_IN_KERNEL + 0x1000, "its kernel stack is not in the image"), (SHARED_IN_KERNEL + 0x800, "it has no user mode trap frame"),
])  # fmt: skip
def test_kernel_stack_that_is_somewhere_else(tmp_path, stack, reason):
    base = thaw(tmp_path, TABLES[-1], suspended="waiting", InitialStack=stack)[0]
    assert (base["Call"], base["Detail"]) == ("start", f"{START}{reason}, suspended")


@images
def test_thread_without_a_trap_frame(tmp_path):
    """The kernel stack is there, so that is not the reason."""
    base = thaw(tmp_path, TABLES[-1], TrapFrame=0)[0]
    assert (base["Call"], base["Detail"]) == ("start", START + "it has no user mode trap frame")


@images
@pytest.mark.parametrize("name, field", [
    ("_KTHREAD", "InitialStack"), ("_KTHREAD", "WaitReason"), ("_KSTACK_CONTROL", "StackExpansion"), ("_KSTACK_CONTROL", ""),
])
def test_symbols_that_lack_something(tmp_path, name, field):
    table = json.load(lzma.open(TABLES[-1]))
    del (table["user_types"][name]["fields"] if field else table["user_types"])[field or name]
    base = thaw(tmp_path, TABLES[-1], table, suspended="waiting")[0]
    assert base["Detail"] == START + "it has no user mode trap frame" + ", suspended" * (field != "WaitReason")


@images
def test_thread_that_goes_on_already(tmp_path):
    """The reason of the last wait stays there after the wait."""
    base = thaw(tmp_path, TABLES[-1], State=1, WaitReason=5)[0]
    assert base["Detail"].endswith(", all registers recovered")


# --- which registers are known ---------------------------------------------------------------------------


class Frame(SimpleNamespace):
    """A trap frame, and the pointer to it."""

    __int__ = lambda self: self.address  # noqa: E731
    dereference = lambda self: self  # noqa: E731


@pytest.mark.parametrize("cs, rip, found", [
    (0x33, INJECTED, True), (0x23, 0x10000, True), (0x33, (1 << 47) - 1, True),
    (0x10, INJECTED, False), (0x33, 0xFFFF, False), (0x33, 1 << 47, False), (0x33, 0xFFFFF80012345678, False),
])  # fmt: skip
def test_what_counts_as_a_frame_of_the_user(plugin, cs, rip, found):  # noqa: F811
    self, thread = plugin(fakewin.FakeProcess(b"\xc3"))
    good, inner = Frame(address=0x9000, SegCs=cs, Rip=rip), Frame(address=0x3000, SegCs=0x10, Rip=INJECTED)
    stacks = {0x7000: SimpleNamespace(StackExpansion=1, Previous=SimpleNamespace(InitialStack=0x9190)), 0x9190: SimpleNamespace(StackExpansion=0)}
    self.context.modules["k"] = SimpleNamespace(
        get_type=lambda name: SimpleNamespace(size=0x190),
        object=lambda name, offset, absolute: stacks[offset] if name == "_KSTACK_CONTROL" else {0x9000: good}.get(offset, inner),
    )
    state = vars(thread.Tcb)
    for trap, stack, reason, expected in (
        (good, 0, 6, good), (inner, 0x9190, 6, None), (inner, 0x9190, 5, good), (inner, 0x7000, 5, good), (Frame(address=0), 0x7000, 5, good),
    ):  # fmt: skip
        state.update(State=5, WaitReason=reason, TrapFrame=trap, InitialStack=stack)
        assert self._trap_frame(thread) is (expected if found else None)
    stacks[0x9190] = stacks[0x7000]  # leads to itself
    assert self._trap_frame(thread) is None


@pytest.fixture
def read(plugin, monkeypatch):  # noqa: F811
    """What the plugin knows about a suspended thread, from the frame at the bottom of a kernel stack that leads nowhere."""
    import thaw

    monkeypatch.setattr(thaw, "unwind", SimpleNamespace(GPR=unwind.GPR, recover_user_registers=lambda *_: None), raising=False)

    def make(src, trap=0x5000, state=5, **values):
        self, thread = plugin(src)
        names = "Rip Rsp Rbp Rbx Rsi Rdi Rax Rcx Rdx R8 R9 R10 R11".split()
        frame = SimpleNamespace(**{name: 0x100 + index for index, name in enumerate(names)}, SegCs=0x33, EFlags=0x202, vol=SimpleNamespace(offset=0x5000))
        vars(frame).update({f"Xmm{index}": SimpleNamespace(Low=0, High=0) for index in range(6)}, **values)
        vars(thread.Tcb).update(State=state, WaitReason=5, TrapFrame=trap, FirstArgument=0x40, KernelStack=0)
        thread.vol, self._trap_frame, self._loaded = SimpleNamespace(offset=0x6000), lambda _: frame, []
        self.context.modules["k"] = SimpleNamespace(get_absolute_symbol_address=lambda _: 0)
        return self._user_registers(thread, src)

    return make


def test_suspended_while_it_ran(read):
    """An interrupt does not save all registers, and what is in their place means nothing."""
    src = fakewin.FakeProcess(b"\xc3" * 64)
    regs, quality = read(src, Rip=INJECTED + 9)
    assert quality == "rbx, rsi, rdi, r12-r15 unknown, suspended"
    unknown = {name: engine.poison(unwind.GPR.index(name)) for name in "rbx rsi rdi r12 r13 r14 r15".split()}
    assert {name: value for name, value in regs.items() if value >> 47} == unknown
    assert (regs["rax"], regs["rcx"], regs["rbp"]) == (0x106, 0x107, 0x102)
    assert read(src, Rip=INJECTED + 9, state=1)[1] == "rbx, rsi, rdi, r12-r15 unknown"  # it waits for a CPU
    regs, quality = read(src, Rip=src.ntdll["NtClose"] + 0x14)
    assert quality == "r12-r15 unknown, suspended"
    assert [regs[name] for name in ("rax", "rbx", "rsi", "rdi", "r10")] == [0, 0x103, 0x104, 0x105, 0x40]


def test_32bit_program_outside_of_a_system_call(read):
    """A new thread first prepares its 32-bit side.  Without that, 32-bit code would run as 64-bit code."""
    src, _ = low_process()
    library, call = KERNEL32 + 0x1000, src.ntdll["NtClose"] + 0x14
    assert read(src, trap=0x4000, Rip=library) == (None, "the state of its 32-bit code is not known, suspended")
    assert read(src, trap=0x4000, Rip=call)[1] == "r12-r15 unknown, suspended"
    assert read(src, trap=0x5000, Rip=library)[0]
    assert read(fakewin.FakeProcess(b"\xc3"), trap=0x4000, Rip=library)[0]


def test_interrupted_in_32bit_code(read):
    """A page fault, for example.  The trap frame says which kind of code it was."""
    src, _ = low_process()
    regs, quality = read(src, Rip=KERNEL32 + 0x1000, SegCs=0x23, WaitReason=0)
    assert regs["cs"] == engine.CODE32 and quality.startswith("rbx, rsi, rdi, r12-r15 unknown")
    regs, _ = read(src, Rip=src.ntdll["NtClose"] + 0x14, SegCs=0x23)
    assert regs["cs"] == engine.CODE32 and regs["rax"] == 0x106  # 32-bit code makes no system calls, whatever comes before
    assert "cs" not in read(src, Rip=KERNEL32 + 0x1000)[0]
    assert read(fakewin.FakeProcess(b"\xc3"), Rip=INJECTED, SegCs=0x23) == (None, "it is in 32-bit code of a 64-bit program, suspended")


def test_registers_that_the_kernel_stack_has(read, monkeypatch):
    """Of a system call, those that it preserves and the trap frame lacks.  Of an interrupt, others as well."""
    import thaw

    asked, saved = [], {"r12": 0xC, "xmm6": 0x66}
    monkeypatch.setattr(thaw.unwind, "recover_user_registers", lambda *known: asked.append(known[-1]) or saved)
    src = fakewin.FakeProcess(b"\xc3" * 64)
    regs, quality = read(src, Rip=src.ntdll["NtClose"] + 0x14, state=1)
    assert (regs["r12"], regs["ymm6"], regs["rbx"], quality) == (0xC, 0x66, 0x103, "all registers recovered")
    saved.update(rbx=0xB)
    regs, quality = read(src, Rip=INJECTED + 9, state=1)
    assert (regs["rbx"], regs["rax"], quality) == (0xB, 0x106, "all registers recovered, except the upper halves of ymm0-ymm15")
    assert asked == [None, (INJECTED + 9, 0x101)]
