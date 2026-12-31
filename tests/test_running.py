"""Threads that were on a CPU when the image was taken: their registers are in the notes of a VirtualBox core dump."""
import ctypes
import random
import struct
from ctypes import c_uint16 as u16, c_uint32 as u32, c_uint64 as u64
from types import SimpleNamespace

import fakewin
import pytest
import winimage
from fakewin import CONTEXT, INJECTED, STACK, TEB
from test_core import wow64
from test_plugin import TABLES, run
from thawcore import engine, explore, source

GENERAL = "rax rbx rcx rdx rsi rdi r8 r9 r10 r11 r12 r13 r14 r15 rip rsp rbp rflags".split()
CR3 = 0x2556D000


def structure(name, *fields):
    return type(name, (ctypes.LittleEndianStructure,), {"_pack_": 1, "_fields_": list(fields)})


Selector = structure("Selector", ("base", u64), ("limit", u32), ("attributes", u32), ("selector", u16), ("reserved", u16 * 3))
Table = structure("Table", ("address", u64), ("size", u32), ("reserved", u32))
Fxsave = structure(
    "Fxsave", ("words", u16 * 4), ("pointers", u64 * 2), ("mxcsr", u32), ("mask", u32), ("x87", u64 * 16),
    ("xmm", u64 * 32), ("reserved", u64 * 12),
)  # fmt: skip
# DBGFCORECPU of VirtualBox, field by field
Cpu = structure(
    "Cpu", *((name, u64) for name in GENERAL), *((name, Selector) for name in ("cs", "ds", "es", "fs", "gs", "ss")),
    ("cr0", u64), ("cr2", u64), ("cr3", u64), ("cr4", u64), ("dr", u64 * 8), ("gdtr", Table), ("idtr", Table),
    ("ldtr", Selector), ("tr", Selector), ("sysenter", u64 * 3), ("msr", u64 * 9), ("xcr", u64 * 2),
    ("size", u32), ("padding", u32), ("fxsave", Fxsave), ("used", u64), ("compact", u64), ("header", u64 * 6),
    ("upper", u64 * 32), ("rest", ctypes.c_uint8 * (8192 - 832)),
)  # fmt: skip


def cpu(code=0x33, cr3=CR3, gs=TEB, **values) -> Cpu:
    """The note of a CPU, by default one that runs the thread of the tests.  Everything not named is noise."""
    note = Cpu.from_buffer_copy(random.Random(1).randbytes(ctypes.sizeof(Cpu)))
    note.cs.selector, note.cr3, note.gs.base, note.used, note.fxsave.mxcsr = code, cr3, gs, 7, 0x1F80
    for name, value in {"rip": INJECTED, "rsp": STACK + 0x8000, "rflags": 0x202, **values}.items():
        setattr(note, name, value)
    return note


KERNEL = {"code": 0x10, "cr3": 0x1AA000, "gs": 0xFFFFF8030621C000, "rip": 0xFFFFF8037647B60B}


def reader(data: bytes):
    """Reads like Volatility, which does not accept a length of 0."""

    def read(address, length):
        if length <= 0:
            raise ValueError("Length must be positive")
        return data[address : address + length] if address + length <= len(data) else None

    return read


# --- the notes ------------------------------------------------------------------------------------


def test_registers_in_a_note():
    assert ctypes.sizeof(Cpu) == 0x2248  # what VirtualBox 7.2.12 writes
    note = cpu(**{name: 0x1111 * index for index, name in enumerate(GENERAL, 1)})
    note.fs.base, note.fxsave.mxcsr = 0x7000, 0xABCD1FA0
    note.fxsave.xmm[:], note.upper[:] = range(100, 132), range(200, 232)
    other = cpu(rflags=0xFFFFFFFF)
    other.used = 3  # the upper halves are not in use, whatever is there
    first, second = source.processors(reader(winimage.core_dump(b"memory", [bytes(note), bytes(other)])))
    assert (first.number, first.code, first.cr3) == (0, 0x33, CR3) and second.number == 1
    names = [*GENERAL[:-1], "eflags"]
    expected = {name: 0x1111 * index for index, name in enumerate(names, 1)}
    expected.update(eflags=0x1111 * 18 & 0xCD5 | 0x202, fs_base=0x7000, gs_base=TEB, mxcsr=0x1FA0)
    for index in range(16):
        parts = 100 + 2 * index, 101 + 2 * index, 200 + 2 * index, 201 + 2 * index
        expected[f"ymm{index}"] = sum(part << 64 * place for place, part in enumerate(parts))
    assert first.regs == expected
    assert second.regs["eflags"] == 0xCD5 | 0x202
    assert second.regs["ymm15"] == other.fxsave.xmm[30] | other.fxsave.xmm[31] << 64
    assert set(first.regs) <= set(engine.REGISTERS)


def test_files_that_have_no_registers():
    whole = winimage.core_dump(b"memory", [bytes(cpu())])
    assert len(source.processors(reader(whole))) == 1
    named = whole.replace(b"VBCPU\0\0\0", b"VBCPX\0\0\0")
    other = whole.replace(struct.pack("<I", 0xB01), struct.pack("<I", 0xB02), 1)
    short = winimage.core_dump(b"memory", [bytes(cpu())[:1415]])
    empty = whole[:96] + bytes(8) + whole[104:]  # the segment has no content
    beyond = whole[:72] + struct.pack("<Q", 1 << 63) + whole[80:]
    for data in (b"", b"\x7fELF", bytes(4096), b"PAGEDU64" + bytes(4096), named, other, short, empty, beyond):
        assert source.processors(reader(data)) == []
    # A note that is too short does not change the numbers of the others, and the name may have a zero
    several = winimage.core_dump(b"", [b"8 bytes.", bytes(cpu())])
    assert [c.number for c in source.processors(reader(several))] == [1]
    zero = whole.replace(struct.pack("<II", 5, 0x2248), struct.pack("<II", 6, 0x2248))
    swapped = whole[:64] + whole[120:176] + whole[64:120] + whole[176:]  # the memory comes first
    enough = winimage.core_dump(b"", [bytes(cpu())[:1416]])
    for data in (zero, swapped, enough):
        assert len(source.processors(reader(data))) == 1


def test_damaged_files():
    """Whatever is in the headers, the result is a list, and it takes no time."""
    rng = random.Random(9)
    whole = winimage.core_dump(b"", [bytes(cpu())] * 3)
    places = [*range(32, 176), *range(176, 232), *range(9020, 9040)]  # the headers of the file, segments and notes
    for _ in range(3000):
        data = bytearray(whole[: rng.choice((len(whole), rng.randrange(len(whole))))])
        for place in rng.sample(places, rng.randint(1, 4)):
            if place < len(data):
                data[place] = rng.choice((0, 1, 4, 0x7F, 0x80, 0xFF, rng.randrange(256)))
        assert len(source.processors(reader(bytes(data)))) <= 3
    # Not more than a part of a segment that claims to be large, and only of the first one with notes
    asked = []
    large = bytearray(whole[:64] + (whole[64:72] + struct.pack("<4Q", 0x1000, 0, 0, 1 << 40) + bytes(16)) * 9)
    struct.pack_into("<H", large, 56, 9)
    padded = bytes(large).ljust(3 << 20, b"\0")
    assert source.processors(lambda address, length: asked.append(length) or reader(padded)(address, length)) == []
    assert sum(asked) < 2 << 20


# --- which thread it is -----------------------------------------------------------------------------


@pytest.fixture
def plugin(monkeypatch):
    """The plugin, for one thread that Windows says is running, and CPUs that a test chooses."""
    import thaw

    for name, module in (("engine", engine), ("source", source)):
        monkeypatch.setattr(thaw, name, module, raising=False)  # outside of Volatility they are not found

    def make(src, *notes, shadow=None, tid=None, teb=TEB, begin=fakewin.KERNEL32 + 0x1000, fresh=False):
        shadow = {} if shadow is None else {"UserDirectoryTableBase": shadow}
        block = SimpleNamespace(**shadow, has_member=lambda name: name in shadow)
        tcb = SimpleNamespace(State=2, Teb=teb, SystemCallNumber=0, StackLimit=0xD00000001000, StackBase=0xD00000007000)
        thread = SimpleNamespace(Tcb=tcb, Cid=SimpleNamespace(UniqueThread=5000), Win32StartAddress=begin,
                                 owning_process=lambda: SimpleNamespace(Pcb=block))  # fmt: skip
        monkeypatch.setattr(thaw.threads.Threads, "list_threads", lambda *_: [thread])
        src._layer, src.process = SimpleNamespace(config={"page_map_offset": CR3 | 2}), None
        self = thaw.Thaw.__new__(thaw.Thaw)
        monkeypatch.setattr(thaw.Thaw, "config", {"kernel": "k", "tid": tid, "fresh": fresh}, raising=False)
        monkeypatch.setattr(thaw.Thaw, "context", SimpleNamespace(modules={"k": None}), raising=False)
        self._reply, self._cpus = None, source.processors(reader(winimage.core_dump(b"", [bytes(n) for n in notes])))
        return self, thread

    return make


def found(plugin, src, *notes, **options):
    return list(plugin(src, *notes, **options)[0]._find(None, src))


def test_the_cpu_that_ran_the_thread(plugin):
    src = fakewin.FakeProcess(b"\xc3" * 64)
    ((tid, state, first),) = found(plugin, src, cpu(**KERNEL), cpu(rip=INJECTED + 9, r12=0x1234))
    assert (tid, first.name, first.target) == (5000, "resume", hex(INJECTED + 9))
    assert first.detail == f"called from {INJECTED + 9:#x}, running on CPU 1, all registers from its VBCPU note"
    assert state.regs["r12"] == 0x1234 and state.regs["gs_base"] == TEB and not state.low
    assert set(state.regs) <= set(engine.REGISTERS)


@pytest.mark.parametrize("changed, shadow", [
    ({"cr3": CR3 | 0x802}, None),  # with the number of an address space
    ({"cr3": CR3 | 0x802}, 0), ({"cr3": CR3}, 1), ({"cr3": 0x7000}, 0x7000), ({"cr3": 0x7802}, 0x7001),
])  # fmt: skip
def test_page_tables_of_the_process(plugin, changed, shadow):
    src = fakewin.FakeProcess(b"\xc3")
    assert [first.name for _, _, first in found(plugin, src, cpu(**changed), shadow=shadow)] == ["resume"]


@pytest.mark.parametrize("changed, shadow", [
    (KERNEL, None), ({"code": 0x10}, None), ({"code": 0x30}, None), ({"code": 0x2B}, None), ({"code": 0}, None),
    ({"code": 0x23}, None),  # 32-bit code in a 64-bit program cannot be run
    ({"cr3": CR3 + 0x1000}, None), ({"cr3": CR3 + 0x1000}, 0x7000), ({"cr3": 0x7000}, None), ({"cr3": 0}, 0), ({"cr3": 1}, 1),
    ({"gs": TEB + 0x2000}, None), ({"gs": 0}, None),
    ({"rip": 0xFFFF}, None), ({"rip": 1 << 47}, None), ({"rip": 0xFFFFF8037647B60B}, None),
])  # fmt: skip
def test_cpus_that_did_not_run_the_thread(plugin, changed, shadow):
    """Then everything is as in an image without registers."""
    src = fakewin.FakeProcess(b"\xc3")
    for notes in ([cpu(**changed)], []):
        assert found(plugin, src, *notes, shadow=shadow) == []
        ((_, state, first),) = found(plugin, src, *notes, shadow=shadow, tid=5000)
        assert (first.name, first.detail) == ("start", "start address, unknown argument; its registers were on a CPU")
        assert state.regs["rip"] == fakewin.KERNEL32 + 0x1000


def test_more_than_one_cpu_or_no_teb(plugin):
    src = fakewin.FakeProcess(b"\xc3")
    assert found(plugin, src, cpu(), cpu()) == []
    assert found(plugin, src, cpu(gs=0), teb=0) == []


def test_running_memory_that_has_no_name(plugin):
    """Data that was made executable, memory without a VAD, and code of a file."""
    src = fakewin.FakeProcess(b"\xc3")
    for address in (CONTEXT, 0x12340000):
        ((_, _, first),) = found(plugin, src, cpu(rip=address))
        assert first.target == hex(address)
    library = fakewin.KERNEL32 + 0x1000
    assert found(plugin, src, cpu(rip=library)) == []
    ((_, _, first),) = found(plugin, src, cpu(rip=library), tid=5000)
    assert first.detail == "running on CPU 0, all registers from its VBCPU note"


def test_running_thread_waits_for_nothing(plugin):
    """Right behind a system call, its result is there already."""
    src = fakewin.FakeProcess(b"\xc3")
    after = src.ntdll["NtUserGetMessage"] + 0x14
    ((_, state, _),) = found(plugin, src, cpu(rip=after, rax=1), tid=5000)
    assert engine.Process(src).waiting_in(state) == ""
    assert (state.regs["rip"], state.regs["rax"], state.pending) == (after, 1, False)


def test_thread_that_is_not_running(plugin):
    """Its place says nothing about the memory there, and the kernel remembers its system call."""
    src = fakewin.FakeProcess(b"\xc3")
    self, thread = plugin(src, cpu())
    self._user_registers = lambda *_: ({"rip": CONTEXT, "rsp": STACK}, "all registers recovered")
    assert list(self._find(None, src)) == []
    state = self._resumed(thread, src, {"rip": INJECTED})
    assert (state.regs, state.number, state.low) == ({"rip": INJECTED, "gs_base": TEB}, 0, False)


# --- 32-bit programs ----------------------------------------------------------------------------------

CLOSES = """
    ret 4
    here: push ebx
    push 0
    mov eax, {NtClose}
    mov ecx, gate
    call ecx
    add esp, 8
    ret 4
"""


def low_process():
    process, regs, _ = wow64(CLOSES, only_process=True)
    return process.source, regs


def test_running_32bit_code(plugin):
    src, regs = low_process()
    note = cpu(code=0x23, rip=INJECTED + 3, rsp=regs["rsp"], rbx=0x7C, r14=0x1230)
    ((_, state, first),) = found(plugin, src, note)
    assert first.name == "resume" and first.target == hex(INJECTED + 3)
    assert state.low and state.regs["fs_base"] == TEB + 0x2000 and state.regs["gs_base"] == TEB
    (base,) = explore.explore(engine.Process(src), state, 0)
    assert [e.target for e in base.events if e.kind == "syscall"] == ["<handle 0x7c>"]
    assert base.stop == "thread function returned"
    # What the 32-bit side was doing at its last system call is not where it is now
    assert found(plugin, src, cpu(code=0x23, rip=1 << 32 | INJECTED)) == []


def test_other_32bit_code_borrows_a_running_thread(plugin):
    src, regs = low_process()
    self, thread = plugin(src, cpu(code=0x23, rip=INJECTED + 3, rsp=regs["rsp"], r12=0x10, r13=0x20, r14=0x30, r15=0x40))
    state = self._start_state(thread, src, INJECTED)
    assert state.low and state.regs["rip"] == INJECTED
    assert [state.regs[name] for name in ("r12", "r13", "r14", "r15")] == [0x10, 0x20, 0x30, 0x40]


def test_callers_of_32bit_code_have_short_addresses(plugin):
    """Return addresses have 4 bytes, and may be at a place that is no multiple of 8."""
    src, regs = low_process()
    page = bytearray(src.data[regs["rsp"] & ~0xFFF])
    code = bytearray(src.data[INJECTED])
    code[0x40:0x45] = b"\xe8" + bytes(4)
    src.data[INJECTED] = bytes(code)
    struct.pack_into("<I", page, (regs["rsp"] & 0xFFF) - 4, INJECTED + 0x45)
    src.data[regs["rsp"] & ~0xFFF] = bytes(page)
    src._pages.clear()
    library = 0x77001000  # wow64cpu.dll, which is as good as any
    ((_, _, first),) = found(plugin, src, cpu(code=0x23, rip=library, rsp=regs["rsp"] - 4))
    assert first.detail.startswith(f"called from {INJECTED + 0x45:#x}, running on CPU 0")
    assert found(plugin, src, cpu(rip=library, rsp=regs["rsp"] - 8)) == []  # half of an address for 64-bit code


def test_what_32bit_code_did_before(plugin):
    """The 64-bit side has the registers of the last system call.  They are old as soon as 32-bit code runs."""
    src, regs = low_process()
    saved = bytearray(0x1000)
    struct.pack_into("<Q", saved, 0x488, TEB + 0x1800)  # TlsSlots[1]
    struct.pack_into("<H", saved, 0x802, 0x14C)
    struct.pack_into("<I", saved, 0x804 + 0xB8, INJECTED + 3)
    src.add_region(source.Region(TEB + 0x1000, TEB + 0x2000, "PAGE_READWRITE"), bytes(saved))
    library = 0x77001000
    assert found(plugin, src, cpu(code=0x23, rip=library, rsp=regs["rsp"])) == []
    ((_, _, first),) = found(plugin, src, cpu(rip=library, rsp=regs["rsp"]))
    assert first.detail.startswith(f"called from {INJECTED + 3:#x}, running on CPU 0")


# --- with Volatility -------------------------------------------------------------------------------------


def running_image(isf):
    """(memory, registers) of a program with a thread in the middle of its code."""
    names = fakewin.FakeProcess(b"\xc3").numbers
    close = f"pop r10\nmov eax, {names['NtClose']}\nsyscall\n"
    code = fakewin.asm(f"""org {INJECTED:#x}
    ret                          ; what a new thread would do
    syscall
    here: jc further             ; the CPU is here, and does not wait for anything
    ret
    further: push r15
    push rbx
    push r9
    sub rsp, 0x20
    vmovdqu [rsp], ymm7
    {close * 7}
    ret""")
    src = fakewin.FakeProcess(code)
    regs = src.start()
    image = {"start": fakewin.KERNEL32 + 0x1000, "tid": 5000, "state": 2, **dict.fromkeys(("rbp", "rbx", "rsi", "rdi", "r12", "r13", "r14", "r15", "ymm6"), 0), **regs}
    memory = winimage.build(isf, [(src, "demo.exe", {})], image)
    return memory, {"cr3": image["cr3"], "rip": INJECTED + 3, "rsp": regs["rsp"], "rflags": 0x203, "r15": 0x500, "rbx": 0x504, "r9": 0x508}


@pytest.mark.skipif(not TABLES, reason="THAW_ISF missing")
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_thread_on_a_cpu(tmp_path, isf):
    memory, regs = running_image(isf)
    note = cpu(**regs)
    note.fxsave.xmm[14:16], note.upper[14:16] = (0x600, 0x604), (0x608, 0x60C)
    (base,) = run(tmp_path, isf, winimage.core_dump(memory, [bytes(cpu(**KERNEL)), bytes(note)]), "windows.thaw")
    assert (base["TID"], base["Call"], base["Target"]) == (5000, "resume", hex(INJECTED + 3))
    assert base["Detail"] == f"called from {INJECTED + 3:#x}, running on CPU 1, all registers from its VBCPU note"
    values = [0x600, 0x604, 0x608, 0x60C, 0x508, 0x504, 0x500]
    assert [c["Target"] for c in base["__children"][:-1]] == [f"<handle {value:#x}>" for value in values]
    assert base["__children"][-1]["Call"] == "thread function returned"


@pytest.mark.skipif(not TABLES, reason="THAW_ISF missing")
def test_images_without_the_registers_of_the_thread(tmp_path):
    memory, regs = running_image(TABLES[-1])
    kernel = winimage.core_dump(memory, [bytes(cpu(**KERNEL)), bytes(cpu(**{**regs, "code": 0x10}))])
    for image in (memory, winimage.core_dump(memory, []), kernel):
        assert run(tmp_path, TABLES[-1], image, "windows.thaw") == []
        (base,) = run(tmp_path, TABLES[-1], image, "windows.thaw", "--tid", "5000")
        assert (base["Call"], base["Detail"]) == ("start", "start address, unknown argument; its registers were on a CPU")
