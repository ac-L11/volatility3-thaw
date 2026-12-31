"""32-bit library calls whose code is not in the image: how the stack has to look like behind them."""
import struct

import fakewin
import pytest
from fakewin import asm
from test_core import calls, trace, wow64
from thawcore import avx, kernel, stdcall

CODE, OTHER, SLOT = 0x10000, 0x20000, 0x30000


def pop(code, other="ret 12", slot=OTHER, lost=()):
    """``avx.callee_pop`` of the function at CODE.  Another function is at OTHER, its address is at SLOT."""
    data = {}
    for start, text in ((CODE, code), (OTHER, other)):
        content = asm(f"bits 32\norg {start:#x}\nother equ {OTHER:#x}\nslot equ {SLOT:#x}\n{text}")
        for page in range(0, len(content), 0x1000):
            data[start + page] = content[page : page + 0x1000].ljust(0x1000, b"\xcc")
    data[SLOT] = struct.pack("<I", slot).ljust(0x1000, b"\0")

    def read(address, size):
        pages = [data.get(page) for page in range(address & ~0xFFF, address + size, 0x1000)]
        if any(page is None for page in pages) or any(page in lost for page in range(address & ~0xFFF, address + size, 0x1000)):
            return None
        return b"".join(pages)[address & 0xFFF :][:size]

    return avx.callee_pop(read, CODE)


@pytest.mark.parametrize("size, code", [
    (16, "push ebp\nmov ebp, esp\npop ebp\nret 16"),
    (0, "mov eax, [esp+4]\nret"),  # cdecl: the caller removes them
    (12, "mov edi, edi\npush ebp\nmov ebp, esp\npop ebp\njmp other\nret 24"),  # what follows is another function
    (12, "jmp [slot]\nint3\nret 24"),  # most of kernel32.dll: GetThreadId was 24 instead of 4
    (12, "push other\nret\nret 24"), (12, "push dword [slot]\nret"),  # hooks
    (8, "test eax, eax\njz done\nmov eax, 1\nret 8\ndone: xor eax, eax\nret 8\nret 24"),
    (8, "test eax, eax\njz there\nret 8\nalign 4096\nthere: ret 8"),
    (8, "again: loop again\njecxz again\ndec eax\njnz again\nret 8"),
    (4, "test eax, eax\njz bad\nret 4\nbad: call other\nint3\nret 24"),  # a call that never returns
    (4, "test eax, eax\njz bad\nret 4\nbad: mov ecx, 5\nint 0x29\nret 24"),  # the same
    (4, "test eax, eax\njz more\nret 4\nmore: jmp [eax*4+slot]\nret 24"),  # nobody knows where that goes
])  # fmt: skip
def test_size_of_arguments(size, code):
    assert pop(code) == size


@pytest.mark.parametrize("code, options", [
    ("jmp eax\nret 24", {}), ("jmp [eax]\nret 24", {}), ("jmp [fs:slot]\nret 24", {}), ("push eax\nret\nret 24", {}),
    ("jmp 0x33:other\nret 24", {}), ("retf", {}), ("iret", {}), ("again: jmp again\nret 24", {}), ("ud2\nret 24", {}),
    ("test eax, eax\njz more\nret 8\nmore: ret 12", {}),  # one of them is wrong
    ("ret 0xC4C0", {}), ("ret 6", {}),  # this is no code
    ("jmp other", {"lost": (OTHER,)}), ("jmp [slot]", {"lost": (SLOT,)}), ("jmp [slot]", {"slot": 0}), ("nop", {"lost": (CODE,)}),
    ("times 4090 nop\nmov eax, 1\nret 8\nalign 4096\nnop", {"lost": (CODE + 0x1000,)}),
    ("times 6000 nop\nret 8", {}),
])  # fmt: skip
def test_unknown_size_of_arguments(code, options):
    assert pop(code, **options) == -1


def test_a_way_whose_code_is_missing_does_not_count():
    code = "test eax, eax\njz there\nret 8\nalign 4096\nthere: ret 8"
    assert pop(code, lost=(CODE + 0x1000,)) == 8
    assert pop("times 4090 nop\nret 8\nnop") == pop("times 4093 nop\nret 8", lost=(CODE + 0x1000,)) == 8  # up to the end of the page


USER32 = 0x75000000  # the page of the code, then those of the tables


def library(code, name, lost=(0x1000,), path="\\Windows\\SysWOW64\\user32.dll", base=USER32, bits=32):
    """Adds a DLL with one function.  The pages ``lost`` are paged out."""

    def prepare(source):
        content = asm(f"bits {bits}\norg {base + 0x1000:#x}\n{code}").ljust(0x1001, b"\xcc")  # so that the tables are elsewhere
        file = path.rpartition("\\")[2]
        image = fakewin.make_pe(file, content, {name: 0x1000})
        source.modules.append(fakewin.Module(base, len(image), file))
        source.add_region(fakewin.Region(base, base + len(image), "PAGE_EXECUTE_WRITECOPY", False, path), image)
        for page in lost:
            del source.data[base + page]

    return prepare


# Calls the function with four arguments, then tells the system what it returned and where the stack is
FOUR = f"""
    push ebp
    mov ebp, esp
    push 4
    push 3
    push 2
    push 1
    mov eax, {USER32 + 0x1000:#x}
    call eax
    mov ecx, ebp
    sub ecx, esp                 ; what is left on the stack
    push ecx
    push eax
    push 0
    mov eax, {{NtClose}}
    mov ecx, gate
    call ecx
    mov eax, [esp+8]
    mov esp, ebp
    push eax
    push 0
    mov eax, {{NtClose}}
    mov ecx, gate
    call ecx
    mov esp, ebp
    pop ebp
    ret 4
"""


def handles(base):
    return [e.target for e in base.events if e.name == "NtClose"]


@pytest.mark.parametrize("left, code", [
    (0, "call $+0x1000\nret 16"), (16, "call $+0x1000\nret"),  # stdcall, cdecl
    (8, "call $+0x1000\njmp more\nret 16\nmore: ret 8"),
])  # fmt: skip
def test_stack_behind_a_32bit_call_that_is_cut_short(left, code):
    base = wow64(FOUR, prepare=library(code, "SomeFunction", lost=(0x2000,)))
    first = base.events[0]
    assert first.name == "user32.dll!SomeFunction" and first.basis == kernel.ASSUMED
    assert first.result == "0x0 (cut short: user32.dll+0x2000 is paged out)"
    assert handles(base) == ["<handle 0x0>", f"<handle {left:#x}>"] and base.stop == "thread function returned"


@pytest.mark.parametrize("options", [
    {"lost": (0x1000,)},  # no code at all
    {"lost": (0x2000,), "path": "\\Program Files\\Some\\user32.dll"},  # nobody knows how its compiler uses "ret"
], ids=["paged out", "not from Windows"])  # fmt: skip
def test_32bit_call_of_unknown_size_ends_the_trace(options):
    base = wow64(FOUR, prepare=library("call $+0x1000\nret 16", "SomeFunction", **options))
    where = f"user32.dll+{options['lost'][0]:#x}"
    assert base.stop == f"{where} is paged out (at {where}), and the size of the arguments of user32.dll!SomeFunction is unknown"
    assert not calls(base) and not base.events[0].result


def test_64bit_part_of_a_32bit_call_cannot_be_left():
    code = f"mov ecx, {0x77001000:#x}\ncall ecx\nret 16"  # the gate that ``wow64`` adds
    base = wow64(FOUR, prepare=library(code, "SomeFunction", lost=()), inside="mov rax, 0x123456789000\nmov rax, [rax]")
    assert base.stop.startswith("0x123456789000 is not mapped (at wow64cpu.dll+") and "unknown" not in base.stop
    assert not base.events[0].result


def test_hook_in_a_function_does_not_tell_its_size():
    """The code of a hook is not from Windows either.  This is how Delphi ends a part of a function."""
    hook = fakewin.INJECTED + 0x400
    code = f"cmp dword [esp+4], 99\nje {hook:#x}\ncall $+0x1000-10\nret 16"
    code32 = FOUR.replace("ret 4", f"ret 4\ntimes {hook:#x}-($-$$)-{fakewin.INJECTED:#x} nop\npush done\nxor eax, eax\nret\ndone: ret 16")
    base = wow64(code32, prepare=library(code, "SomeFunction", lost=(0x2000,)))
    assert "cut short" in base.events[0].result and handles(base) == ["<handle 0x0>"] * 2


# --- no code at all: the list of sizes ---------------------------------------------------------


@pytest.mark.parametrize("name, left", [("EnumDisplayDevicesA", 0), ("GetClassNameA", 4), ("EnumWindows", 8), ("GetForegroundWindow", 16)])
def test_size_of_a_function_whose_code_is_missing(name, left):
    base = wow64(FOUR, prepare=library("ret 24", name))
    first = base.events[0]
    assert (first.name, first.basis) == (f"user32.dll!{name}", kernel.ASSUMED)
    assert first.result == "0x0 (cut short: user32.dll+0x1000 is paged out)"
    assert handles(base) == ["<handle 0x0>", f"<handle {left:#x}>"] and base.stop == "thread function returned"


def test_code_counts_more_than_the_list():
    base = wow64(FOUR, prepare=library("call $+0x1000\nret 8", "EnumDisplayDevicesA", lost=(0x2000,)))
    assert handles(base) == ["<handle 0x0>", "<handle 0x8>"]


def test_list_of_sizes():
    assert all(0 <= size <= avx.MAX_ARGUMENTS and not size % 4 for size in stdcall.SIZES.values())
    names = [name for sizes in stdcall._BY_SIZE.values() for names in sizes.values() for name in names.split()]
    assert len(names) == len(set(names)) == len(stdcall.SIZES)  # no function is there twice
    for name, size in stdcall.SIZES.items():  # functions with text come in pairs that take the same
        assert stdcall.SIZES.get(name[:-1] + "W", size) == size if name[-1] == "A" else True


@pytest.mark.parametrize("name", [
    "advapi32.dll!RegOpenKeyExA", "ws2_32.dll!connect", "ws2_32.dll!WSAStartup", "urlmon.dll!URLDownloadToFileA",
    "user32.dll!GetMessageA",
])  # fmt: skip
def test_list_has_no_function_that_reports_success_with_0(name):
    """A call that is cut short returns 0.  GetMessage would say that the program has to end."""
    assert name not in stdcall.SIZES and name[:-1] + "W" not in stdcall.SIZES


# --- functions whose address is not in the image ---------------------------------------------

KERNEL32 = 0x76000000


def ask(name, low, module=USER32, file="kernel32.dll"):
    """Asks GetProcAddress twice for a function, which is called if there is one.  Then tells where the stack is."""
    prepare = lambda source: (  # noqa: E731
        library("ret", "Unrelated", lost=(), bits=32 if low else 64)(source),
        library("call $+0x1000\nret 8", "GetProcAddress", (0x2000,), f"\\Windows\\System32\\{file}", KERNEL32, 32 if low else 64)(source),
    )  # fmt: skip
    if low:
        return wow64(f"""
        push ebp
        mov ebp, esp
        push ebx
        mov ebx, 2
        again:
        push name
        push {module:#x}
        mov eax, {KERNEL32 + 0x1000:#x}
        call eax
        test eax, eax
        jz none
        push 4
        push 3
        push 2
        push 1
        call eax
        none:
        mov ecx, ebp
        sub ecx, esp
        push ecx
        push eax
        push 0
        mov eax, {{NtClose}}
        mov ecx, gate
        call ecx
        mov eax, [esp+8]
        push eax
        push 0
        mov eax, {{NtClose}}
        mov ecx, gate
        call ecx
        lea esp, [ebp-4]
        dec ebx
        jnz again
        pop ebx
        pop ebp
        ret 4
        name: db "{name}", 0
        """, prepare=prepare)
    (base,) = trace(f"""
    push rbx
    push rsi
    sub rsp, 0x28
    mov ebx, 2
    again:
    lea rdx, [name]
    mov ecx, {module:#x}
    mov eax, {KERNEL32 + 0x1000:#x}
    call rax
    mov rsi, rsp
    test rax, rax
    jz none
    mov ecx, 1
    call rax
    none:
    sub rsi, rsp
    mov r10, rax
    mov eax, {{NtClose}}
    syscall
    lea r10, [rsi+4]
    mov eax, {{NtClose}}
    syscall
    dec ebx
    jnz again
    add rsp, 0x28
    pop rsi
    pop rbx
    ret
    name: db "{name}", 0
    """, prepare=prepare)
    return base


@pytest.mark.parametrize("low, name, left", [
    (True, "EnumDisplayDevicesA", 4), (True, "GetClassNameA", 8), (True, "GetForegroundWindow", 20), (False, "EnumDisplayDevicesA", 4),
])  # fmt: skip
def test_function_whose_address_is_missing(low, name, left):
    base = ask(name, low)
    asked = [e for e in base.events if e.name == "kernel32.dll!GetProcAddress"]
    called = [e for e in base.events if e.name == f"user32.dll!{name}"]
    assert len(asked) == len(called) == 2 and {e.basis for e in asked + called} == {kernel.ASSUMED}
    assert all(e.result.endswith("(cut short: kernel32.dll+0x2000 is paged out; made-up address)") for e in asked)
    assert asked[0].result == asked[1].result and not asked[0].result.startswith("0x0 ")  # the same address each time
    assert {e.result for e in called} == {"0x0 (cut short: its address is not in the image)"}
    assert called[0].detail.startswith("0x1, ") and called[0].caller.startswith("0x1f0")
    assert handles(base) == ["<handle 0x0>", f"<handle {left:#x}>"] * 2 and base.stop == "thread function returned"
    assert not base.artifacts


@pytest.mark.parametrize("low", [True, False])
@pytest.mark.parametrize("name, module", [("NoSuchFunction", USER32), ("EnumDisplayDevicesA", KERNEL32), ("EnumDisplayDevicesA", USER32 + 8)])
def test_function_that_may_not_exist_gets_no_address(low, name, module):
    base = ask(name, low, module)
    asked = [e.result for e in base.events if e.name == "kernel32.dll!GetProcAddress"]
    assert asked == ["0x0 (cut short: kernel32.dll+0x2000 is paged out)"] * 2 and base.stop == "thread function returned"


def test_address_from_kernelbase():
    (first, second, *_) = ask("EnumDisplayDevicesA", True, file="kernelbase.dll").events
    assert first.name == "kernelbase.dll!GetProcAddress" and second.name == "user32.dll!EnumDisplayDevicesA"


def test_ordinal_gets_no_address():
    base = wow64(f"push 1\npush {USER32:#x}\nmov eax, {KERNEL32 + 0x1000:#x}\ncall eax\nret 4", prepare=lambda source: (
        library("ret", "Unrelated", lost=())(source),
        library("call $+0x1000\nret 8", "GetProcAddress", (0x2000,), "\\Windows\\System32\\kernel32.dll", KERNEL32)(source),
    ))  # fmt: skip
    assert base.events[0].result.startswith("0x0 ") and base.stop == "thread function returned"
