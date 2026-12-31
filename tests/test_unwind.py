"""Unwind through functions produced by a real compiler for x64 Windows."""
import random
import struct
import subprocess
import sys

import capstone
import pefile
import pytest
import unicorn
from unicorn import x86_const as ux

from thawcore import retrace, unwind

CODE = r"""
typedef unsigned long long u64;
#define NI __declspec(noinline)
extern void stop(void); __asm__(".globl stop\n stop: int3\n ret\n");
volatile u64 sink[64];
NI u64 leafish(u64 a){ stop(); return a*3; }
/* needs many callee-saved registers */
NI u64 many(u64 a,u64 b,u64 c,u64 d){ u64 e=sink[1],f=sink[2],g=sink[3],h=sink[4]; u64 r=leafish(a);
  return r+a*b+c*d+e*f+g*h+sink[5]; }
/* callee-saved vector registers */
NI double vectors(double a,double b,double c,double d,u64 n){ double e=sink[6],f=sink[7],g=sink[8]; u64 r=many(n,n+1,n+2,n+3);
  return a*b+c*d+e*f+g+(double)r; }
/* large frame */
NI u64 large(u64 n){ volatile u64 buffer[3000]; buffer[n&63]=n; u64 r=(u64)vectors(n,1,2,3,n); return r+buffer[5]+n; }
/* frame pointer because of a variable size array */
NI u64 dynamic(u64 n){ volatile u64 buffer[n&15|1]; buffer[0]=n; u64 r=large(n)+buffer[0]; return r*n; }
u64 entry(u64 n){ return dynamic(n)+sink[9]; }
u64 ___chkstk_ms_dummy;
"""


def compiled(tmp_path, *flags):
    """(emulator at the entry of the program, base, reader, registers to be found again, their identifiers, stack pointer)"""
    (tmp_path / "a.c").write_text(CODE)
    subprocess.check_call([sys.executable, "-m", "ziglang", "cc", "-target", "x86_64-windows-gnu", *flags, "-ffreestanding",
                           "-fno-sanitize=all", "-mno-stack-arg-probe", "-nostdlib", "-Wl,--entry=entry", "-o", tmp_path / "a.exe", tmp_path / "a.c"])  # fmt: skip
    pe = pefile.PE(tmp_path / "a.exe")
    base, image = pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    uc.mem_map(base, len(image) + 0xFFFF & ~0xFFF)
    uc.mem_write(base, image)
    uc.mem_map(0x100000, 0x100000)
    top, rng = 0x1F0008 - 0x100, random.Random(7)
    names = [n for n in unwind.GPR if n in "rbx rbp rsi rdi r12 r13 r14 r15".split()] + [f"xmm{i}" for i in range(6, 16)]
    ident = {n: getattr(ux, "UC_X86_REG_" + n.upper()) for n in names + ["rsp", "rip"]}
    expected = {n: rng.getrandbits(128 if n[0] == "x" else 64) for n in names}
    for name, value in expected.items():
        uc.reg_write(ident[name], value)
    uc.reg_write(ident["rsp"], top)
    uc.mem_write(top, (0xDEAD0).to_bytes(8, "little"))
    uc.reg_write(ux.UC_X86_REG_RCX, 11)
    uc.reg_write(ident["rip"], base + pe.OPTIONAL_HEADER.AddressOfEntryPoint)

    def read(address, size):
        try:
            return bytes(uc.mem_read(address, size))
        except unicorn.UcError:
            return None

    return uc, base, read, expected, ident, top


@pytest.mark.parametrize("way", ["tables", "code"])
@pytest.mark.parametrize("optimize", ["-O1", "-O2", "-Os", "-O0"])
def test_against_compiled_code(tmp_path, optimize, way):
    uc, base, read, expected, ident, top = compiled(tmp_path, optimize)
    names = list(expected)
    uc.hook_add(unicorn.UC_HOOK_INTR, lambda uc, n, _: uc.emu_stop())
    uc.emu_start(uc.reg_read(ident["rip"]), 0)
    regs = {n: uc.reg_read(i) for n, i in ident.items()}
    regs.update({n: 0 for n in unwind.GPR if n not in regs})
    changed = [n for n in names if regs[n] != expected[n]]
    assert optimize == "-O0" or len(changed) >= 6  # otherwise the test proves nothing
    unwinder, frames = unwind.Unwinder(read, base), 0
    while regs["rip"] != 0xDEAD0:
        if way == "tables":
            unwinder.step(regs)
        else:
            regs = retrace.leave(read, regs)  # without .pdata
        frames += 1
        assert frames < 20
    assert frames >= 5 and regs["rsp"] == top + 8
    assert {n: regs[n] for n in names} == expected


@pytest.mark.parametrize("flags", [["-O0"], *([level, *more] for level in ("-O1", "-O2", "-Os") for more in ([], ["-fomit-frame-pointer"]))], ids="".join)
def test_interrupted_at_any_instruction(tmp_path, flags):
    """The registers of the caller come out right, or not at all.  What is below the stack pointer is lost: the interrupt uses it."""
    uc, base, read, expected, ident, top = compiled(tmp_path, *flags)
    decoder, seen = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64), set()

    def check(uc, address, size, _):
        name = next(decoder.disasm(read(address, size), address)).mnemonic
        regs = {n: uc.reg_read(i) for n, i in ident.items()}
        regs.update({n: 0 for n in unwind.GPR if n not in regs})
        low, interrupted = regs["rsp"], True
        unwinder = unwind.Unwinder(lambda a, n: b"\xcc" * n if 0x100000 <= a < low else read(a, n), base)
        try:
            for _ in range(20):
                interrupted = unwinder.step(regs, interrupted)
                if regs["rip"] == 0xDEAD0:
                    break
        except unwind.UnwindError:
            begin, _, info = unwinder.function(address)
            _, prologue, _, register = read(base + info, 4)
            assert name == "jmp" or register and address - base - begin < prologue, hex(address)
            return
        assert (regs["rip"], regs["rsp"]) == (0xDEAD0, top + 8), hex(address)
        assert {n: regs[n] for n in expected} == expected, hex(address)
        seen.add((name, address))

    uc.hook_add(unicorn.UC_HOOK_INTR, lambda *_: None)
    uc.hook_add(unicorn.UC_HOOK_CODE, check)
    uc.emu_start(uc.reg_read(ident["rip"]), 0xDEAD0)
    assert uc.reg_read(ident["rip"]) == 0xDEAD0 and len(seen) > 100
    assert {"add", "call", "pop", "ret"} <= {name for name, _ in seen}
    assert "push" in {name for name, _ in seen} or len(flags) == 1


# --- the way from a wait to the system call dispatcher -------------------------------------

KERNEL, DRIVER, HANDLER = 0xFFFFF800_10000000, 0xFFFFF805_20000000, 0xFFFFF806_30000000
FRAME, THREAD, DISPATCHER = 0xFFFFA000_00000800, 0xFFFFD608_00001000, KERNEL + 0x5000


def machine():
    """(function that writes to the memory of a kernel, function that adds a module with one function, reader)"""
    memory = {}

    def put(address, data):
        for index, byte in enumerate(data):
            memory[address + index] = byte

    def module(base, begin, info):
        header = bytearray(0x200)
        header[:2] = b"MZ"
        struct.pack_into("<I", header, 0x3C, 0x80)
        struct.pack_into("<4sHHIIIHH", header, 0x80, b"PE\0\0", 0x8664, 0, 0, 0, 0, 240, 0x2022)
        struct.pack_into("<H", header, 0x98, 0x20B)
        struct.pack_into("<I", header, 0x98 + 56, 0x8000)
        struct.pack_into("<I", header, 0x98 + 108, 16)
        struct.pack_into("<II", header, 0x98 + 112 + 8 * 3, 0x1000, 12)
        put(base, header)
        put(base + 0x1000, struct.pack("<3I", begin, begin + 0x100, 0x2000))
        put(base + 0x2000, info)

    def read(address, size):
        try:
            return bytes(memory[address + i] for i in range(size))
        except KeyError:
            return None

    return put, module, read


def code(*codes):
    return struct.pack("<4B", 1, 8, len(codes), 0) + b"".join(struct.pack("<BB", 8, o | r << 4) for o, r in codes) + b"\0\0"


def waiting_thread(owner=DRIVER, thread=THREAD):
    """A service in the kernel or a driver that saves r12-r15 and waits in the kernel."""
    put, module, read = machine()
    module(KERNEL, 0x3000, code((0, 5), (0, 3)))  # push rbx; push rbp
    if owner != KERNEL:
        module(owner, 0x4000, code((0, 15), (0, 14), (0, 13), (0, 12)))  # push r12, r13, r14, r15
    words = [KERNEL + 0x3080, FRAME + 0x80, thread, owner + 0x4080, 15, 14, 13, 12, DISPATCHER + 0x25]
    bottom = FRAME - 8 * len(words) - 0x40
    put(bottom - 0x20, bytes(0x20) + struct.pack(f"<{len(words)}Q", *words))
    return read, bottom - 0x20


def recover(read, stack, modules=((KERNEL, 0x8000), (DRIVER, 0x8000), (HANDLER, 0x8000)), **cpu):
    return unwind.recover_user_registers(read, modules, stack, FRAME, DISPATCHER, THREAD, **cpu)


def test_frames_of_a_driver():
    """Window calls wait in win32k: its functions hold the user's registers."""
    read, stack = waiting_thread()
    found = recover(read, stack)
    assert [found[f"r{i}"] for i in range(12, 16)] == [12, 13, 14, 15]
    assert recover(read, stack, ((KERNEL, 0x8000),)) is None  # without the driver there is no way through


def test_a_chain_with_foreign_values_is_rejected():
    read, stack = waiting_thread(thread=THREAD + 0x40)
    assert recover(read, stack) is None


def test_unwind_table_from_the_loader_list():
    """The first page of a driver may be paged out; the kernel keeps the address of its table elsewhere."""
    read, stack = waiting_thread()
    without_header = lambda address, size: None if DRIVER <= address < DRIVER + 0x1000 else read(address, size)  # noqa: E731
    assert recover(without_header, stack) is None
    found = recover(without_header, stack, ((KERNEL, 0x8000), (DRIVER, 0x8000, DRIVER + 0x1000, 12)))
    assert found and found["r15"] == 15


def test_an_old_return_address_does_not_come_first():
    """It is on the stack below the one of the context switch, and may lead to the dispatcher as well, with other values."""
    put, module, read = machine()
    module(KERNEL, 0x3000, code((0, 5), (0, 3)))  # push rbx; push rbp
    module(DRIVER, 0x4000, code((0, 15), (0, 14), (0, 13), (0, 12)))  # push r12, r13, r14, r15
    module(HANDLER, 0x5000, code((0, 5), (0, 3), (2, 7)))  # sub rsp, 0x40; push rbx; push rbp
    words = [HANDLER + 0x5080, FRAME + 0x80, THREAD, KERNEL + 0x3080, FRAME + 0x80, THREAD, DRIVER + 0x4080, 15, 14, 13, 12, DISPATCHER + 0x25]
    stack = FRAME - 0x100
    put(stack - 8, bytes(0x28) + struct.pack(f"<{len(words)}Q", *words))
    assert [recover(read, stack)[f"r{i}"] for i in range(12, 16)] == [12, 13, 14, 15]
    put(stack + 0x38, bytes(8))
    assert recover(read, stack)["r15"] == 0  # otherwise the test proves nothing


def interrupted_service(place, popped, body=bytes(16)):
    """(function that writes, reader, registers of the CPU) in the service of a driver, ``place`` bytes from its start.
    ``popped``: how many of the registers that it saves are not on the stack, but the user's own."""
    put, module, read = machine()
    module(KERNEL, 0x3000, code((0, 15), (0, 14), (0, 13), (0, 12), (0, 3)))  # push rbx, r12, r13, r14, r15
    module(DRIVER, 0x4000, code((0, 15), (0, 14), (0, 13), (0, 12)))  # push r12, r13, r14, r15
    # Like KiDpcInterrupt: sub rsp, 8; push rbp; push rsi; sub rsp, 0x150; lea rbp, [rsp+0x80], behind what the CPU pushes
    codes = [0x15 | 0x53 << 8, 0x0D | 1 << 8, 0x2A, 0x06 | 0x60 << 8, 0x05 | 0x50 << 8, 0x04 | 2 << 8, 0x0A << 8]
    module(HANDLER, 0x5000, struct.pack("<4B8H", 1, 0x15, len(codes), 0x85, *codes, 0))
    put(DRIVER + 0x4000 + place, body)
    stack = FRAME - 0x40 - 5 * 8
    put(stack - 0x200, bytes(0x200) + struct.pack("<5Q", 15, 14, 13, 12, DISPATCHER + 0x25))
    regs = {**dict.fromkeys(unwind.GPR, 0xBAD), **{f"ymm{i}": 1 << 200 | i for i in range(16)}, "rbx": THREAD, "rbp": FRAME + 0x80}
    regs.update({f"r{15 - index}": 15 - index for index in range(popped)}, rip=DRIVER + 0x4000 + place, rsp=stack + 8 * popped)
    return put, read, regs


def sent_away(put, regs):
    """The interrupt gives the CPU to another thread.  Returns the kernel stack of this one."""
    top = regs["rsp"] & ~0xF
    frame = top - 0x190
    put(frame, bytes(0x150) + struct.pack("<8Q", 0xBAD, regs["rbp"], 0, regs["rip"], 0x10, 0x202, regs["rsp"], 0x18))
    words = [frame + 0x80, KERNEL + 0x3080, *(regs[name] for name in ("r15", "r14", "r13", "r12", "rbx")), HANDLER + 0x5080]
    put(frame - 8 * len(words) - 0x30, bytes(0x30) + struct.pack("<8Q", *words))
    return frame - 8 * len(words) - 0x30


USER = {"rip": 0x769A34E0, "rsp": 0x19F544}
KEPT = {**{name: 0x100 + index for index, name in enumerate(["rbx", "rsi", "rdi", "r12", "r13", "r14", "r15"])}, **{f"xmm{i}": i << 64 | i for i in range(6, 16)}}


def faulted(lost=(), **changed):
    """(reader, kernel stack) of a thread that waits for a page of its program: a function of the kernel has saved all
    registers but the ``lost`` ones, and a handler of the page fault has called it."""
    put, module, read = machine()
    pushed = [name for name in KEPT if name[0] == "r" and name not in lost]
    vectors = [name for name in KEPT if name[0] == "x" and name not in lost]
    codes = [part for index, name in enumerate(vectors) for part in (8 | (8 | int(name[3:]) << 4) << 8, index)]
    codes += [8 | 1 << 8, 0xA0 // 8, *(8 | unwind.GPR.index(name) << 12 for name in pushed)]
    module(KERNEL, 0x3000, struct.pack(f"<4B{len(codes) + 1}H", 1, 8, len(codes), 0, *codes, 0))
    # Like KiPageFault: push rbp; sub rsp, 0x158; lea rbp, [rsp+0x80], behind what the CPU pushes and the error code
    begin = [0x0D | 1 << 8, 0x2B, 0x05 | 0x50 << 8, 0x04 | 10 << 8 | 1 << 12]
    known = struct.pack("<4B6H", 1, 0x15, 5, 0x85, 0x15 | 0x53 << 8, *begin, 0) if "frame" not in changed else struct.pack("<4B4H", 1, 0x0D, 4, 0, *begin)
    module(HANDLER, 0x5000, known)
    trap = {"rbp": 0x19F5C0, "error": 0x14, "rip": USER["rip"], "cs": 0x23, "flags": 0x202, "rsp": USER["rsp"], "ss": 0x2B, **changed}
    put(FRAME, bytes(0x158) + struct.pack("<7Q", *(trap[name] for name in ("rbp", "error", "rip", "cs", "flags", "rsp", "ss"))))
    frame = b"".join(KEPT[name].to_bytes(16, "little") for name in vectors).ljust(0xA0, b"\0")
    frame += struct.pack(f"<{len(pushed) + 1}Q", *(KEPT[name] for name in pushed), HANDLER + 0x5080)
    stack = FRAME - 0x40 - len(frame)
    put(stack, bytes(0x30) + struct.pack("<2Q", changed.get("frame", FRAME + 0x80), KERNEL + 0x3080) + frame)
    return read, stack


def test_interrupted_in_the_program_itself():
    """The way ends where the trap frame says, so it has gone through all functions that saved something."""
    assert recover(*faulted(), user=(USER["rip"], USER["rsp"])) == KEPT


@pytest.mark.parametrize("options, user", [
    ({}, None),  # in a system call: the way has to end at the dispatcher
    ({}, (USER["rip"] + 1, USER["rsp"])), ({}, (USER["rip"], USER["rsp"] + 8)),
    ({"rip": 0x769A34E8}, (USER["rip"], USER["rsp"])), ({"rsp": 0}, (USER["rip"], USER["rsp"])),
    ({"frame": FRAME + 0x90}, (USER["rip"], USER["rsp"])),  # not the rbp of such a handler
    *(({"lost": [name]}, (USER["rip"], USER["rsp"])) for name in ("rbx", "rdi", "r12", "r15", "xmm6", "xmm15")),  # nobody knows it
])  # fmt: skip
def test_interrupted_in_the_program_and_not_certain(options, user):
    assert recover(*faulted(**options), user=user) is None


def test_system_call_whose_code_is_not_in_the_image():
    """Then it looks like an interrupt.  The way to the dispatcher counts as before."""
    read, stack = waiting_thread()
    expected = recover(read, stack)
    assert expected and recover(read, stack, user=(USER["rip"], USER["rsp"])) == expected


POPS = bytes.fromhex("415f 415e 415d 415c c3")  # r15, r14, r13, r12


@pytest.mark.parametrize("way", ["on a CPU", "sent away"])
@pytest.mark.parametrize("place, popped, body", [
    (0x80, 0, bytes(4)), (0x90, 0, POPS + bytes(4)), (0x94, 2, POPS[4:] + bytes(4)), (0x98, 4, POPS[8:] + bytes(4)),
    (0x98, 4, b"\xf3" + POPS[8:] + bytes(4)), (0, 4, bytes(4)),
])  # fmt: skip
def test_interrupted_during_a_system_call(way, place, popped, body):
    """In the middle, while it returns, and before it saved anything."""
    put, read, regs = interrupted_service(place, popped, body)
    found = recover(read, 0, cpu=regs) if way == "on a CPU" else recover(read, sent_away(put, regs))
    assert [found[f"r{i}"] for i in range(12, 16)] == [12, 13, 14, 15]
    if way == "on a CPU":
        assert (found["xmm6"], found["xmm15"]) == (6, 15)  # what the kernel saves of them is not wider


@pytest.mark.parametrize("way", ["on a CPU", "sent away"])
@pytest.mark.parametrize("popped, body, changed", [
    (0, b"\xe9" + bytes(4), {}), (0, b"\xeb" + bytes(4), {}), (0, bytes.fromhex("48ff25 00000000"), {}), (0, bytes.fromhex("ffe0 0000"), {}), (0, bytes.fromhex("41ffe2 00"), {}),
    (2, POPS[4:8] + b"\xe9" + bytes(4), {}),  # a jump may go to another function, and then the stack is not as the unwind codes say
    (2, POPS[4:8] + bytes(4), {}), (0, b"", {}),  # no end of a function, and code that is not in memory
    (0, bytes(4), {"rbx": THREAD + 0x40}), (0, bytes(4), {"rbp": FRAME}), (0, bytes(4), {"rsp": FRAME - 0x70}), (0, bytes(4), {"rip": 0x7FF812345678}),
])  # fmt: skip
def test_interrupted_where_the_way_back_is_not_certain(way, popped, body, changed):
    put, read, regs = interrupted_service(0x90, popped, body)
    regs.update(changed)
    assert (recover(read, 0, cpu=regs) if way == "on a CPU" else recover(read, sent_away(put, regs))) is None


def test_steps_that_are_refused():
    """By themselves, and not because of where they lead."""
    for body in (POPS[4:8] + bytes(4), POPS[4:8] + b"\xe9" + bytes(4)):
        _, read, regs = interrupted_service(0x90, 2, body)
        with pytest.raises(unwind.UnwindError, match="^interrupted before"):
            unwind.Unwinder(read, DRIVER).step(regs, True)
    put, read, regs = interrupted_service(0x90, 0)
    put(HANDLER + 0x5010, bytes(8))
    with pytest.raises(unwind.UnwindError, match="^interrupted before"):  # what it saves may lie relative to a register that is not set yet
        unwind.Unwinder(read, HANDLER).step({**regs, "rip": HANDLER + 0x5010}, True)


def test_cpu_in_a_function_without_unwind_data():
    """It has nothing on the stack but its return address."""
    put, read, regs = interrupted_service(0x80, 0)
    put(DRIVER + 0x4200, bytes(4))
    put(regs["rsp"] - 8, struct.pack("<Q", regs["rip"]))
    found = recover(read, 0, cpu={**regs, "rip": DRIVER + 0x4200, "rsp": regs["rsp"] - 8})
    assert [found[f"r{i}"] for i in range(12, 16)] == [12, 13, 14, 15]


CUT_OFF = [((1, 0),), ((1, 1),), ((1, 1), (0, 0)), ((4, 3),), ((5, 3),), ((5, 3), (0, 0)), ((8, 6),), ((9, 6),), ((9, 6), (0, 0))]
SAVED = (0, 15), (0, 14), (0, 13), (0, 12)


@pytest.mark.parametrize("last", CUT_OFF)
def test_unwind_codes_that_end_half_way(last):
    """The memory of the kernel may be damaged.  Then nothing is known, which is no reason to stop."""
    put, read, regs = interrupted_service(0x80, 0)
    assert recover(read, 0, cpu=regs)
    put(DRIVER + 0x2000, code(*SAVED, *last))
    with pytest.raises(unwind.UnwindError, match="cut off$"):
        unwind.Unwinder(read, DRIVER).step(dict(regs))
    assert recover(read, 0, cpu=regs) is None and recover(read, sent_away(put, regs)) is None


@pytest.mark.parametrize("place, last", [*((0, last) for last in CUT_OFF), (0x80, ((6, 0),)), (0x80, ((7, 0),))])
def test_the_end_that_is_missing_does_not_matter(place, last):
    """That part of the function has not run, or the code only describes its end."""
    put, read, regs = interrupted_service(place, 0 if place else 4)
    put(DRIVER + 0x2000, code(*SAVED, *last))
    assert [recover(read, 0, cpu=regs)[f"r{i}"] for i in range(12, 16)] == [12, 13, 14, 15]


@pytest.mark.parametrize("frame, codes, reason", [
    (0, ((3, 0),), "^no frame register$"), (1, ((3, 0),), "^rcx is not known$"), (0x4B, ((4, 3), (0, 0)), "^r11 is not known$"),
])  # fmt: skip
def test_frame_register_that_cannot_be(frame, codes, reason):
    """Of a waiting thread of the program, only the registers are known that every function preserves."""
    put, read, regs = interrupted_service(0x80, 0)
    info = bytearray(code(*codes))
    info[3] = frame
    put(DRIVER + 0x2000, info)
    with pytest.raises(unwind.UnwindError, match=reason):
        unwind.Unwinder(read, DRIVER).step({name: regs[name] for name in ["rip", "rsp", *retrace.KEPT]})


def test_unwind_data_that_is_noise():
    rng = random.Random(7)
    put, read, regs = interrupted_service(0x80, 0)
    stack = sent_away(put, regs)
    known = {name: regs[name] for name in ["rip", "rsp", *retrace.KEPT]}
    ends = {True: 0, False: 0}
    for _ in range(1000):
        for base in (KERNEL, DRIVER, HANDLER):
            put(base + 0x2000, bytes((1 | rng.choice((0, 0, 0, 4)) << 3, 8, rng.randrange(6), rng.choice((0, 0x85, rng.randrange(256))))) + rng.randbytes(24))
        assert {type(recover(read, 0, cpu=regs)), type(recover(read, stack))} <= {dict, type(None)}
        try:
            unwind.Unwinder(read, DRIVER).step(dict(known))
            ends[True] += 1
        except unwind.UnwindError:
            ends[False] += 1
    assert min(ends.values()) > 50  # otherwise the test proves nothing
