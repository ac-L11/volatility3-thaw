"""Behaviour of the engine on small pieces of injected code."""
import struct
import time

import fakewin
import pytest
import unicorn
from fakewin import CONTEXT, INJECTED, NTDLL, TIME, FakeProcess, asm, count_pages
from thawcore import engine, explore, kernel, pe, syscalls
from thawcore.source import Region, frame, prototype


def trace(code, limits=None, prepare=None, branches=0, reply=None, **options):
    """Assemble and run code.  {Name} becomes a syscall number, {&Name} an address."""
    names = FakeProcess(b"\xc3")
    for name, number in names.numbers.items():
        code = code.replace("{" + name + "}", str(number)).replace("{&" + name + "}", hex(names.ntdll[name]))
    for name, address in names.kernel32.items():
        code = code.replace("{&" + name + "}", hex(address))
    source = FakeProcess(asm(f"org {INJECTED:#x}\n" + code), **options)
    if prepare:
        prepare(source)
    state = engine.State(source.start(), last_unbacked=INJECTED)
    return explore.explore(engine.Process(source, reply), state, branches, 3, limits)


def calls(t):
    return [(e.name, e.origin) for e in t.events if e.kind == "syscall"]


def test_table_matches_stubs():
    source = FakeProcess(b"\xc3")
    table = syscalls.build(source)
    assert {n: i for i, n in table.names.items()} == source.numbers
    assert not table.inferred and not table.notes


def test_hooked_stub_number_is_inferred():
    source = FakeProcess(b"\xc3", hooked=("NtOpenFile", "NtClose"))
    table = syscalls.build(source)
    assert table.inferred == {n: source.numbers[n] for n in ("NtOpenFile", "NtClose")}
    assert table.names[source.numbers["NtOpenFile"]] == "NtOpenFile"


def test_no_inference_when_order_is_broken():
    source = FakeProcess(b"\xc3", hooked=("NtOpenFile",))
    page = source.ntdll["NtClose"] & ~0xFFF
    data = bytearray(source.data[page])
    struct.pack_into("<I", data, (source.ntdll["NtClose"] & 0xFFF) + 4, 0x1FF)
    source.data[page] = bytes(data)
    assert "NtOpenFile" not in syscalls.build(source).names.values()


def test_origin_direct_indirect_ntdll():
    code = """
    sub rsp, 0x38
    mov r10, -1
    mov eax, {NtTestAlert}
    syscall                      ; direct
    mov rax, {&NtTestAlert}
    call rax                     ; normal
    mov r10, -1
    mov eax, {NtTestAlert}
    mov r11, {&NtTestAlert}+0x12
    call r11                     ; jumps to the syscall instruction of the right stub
    mov eax, {NtYieldExecution}
    mov r11, {&NtTestAlert}+0x12
    call r11                     ; right instruction, foreign number
    add rsp, 0x38
    ret
    """
    (base,) = trace(code)
    assert calls(base) == [("NtTestAlert", "direct"), ("NtTestAlert", "ntdll"), ("NtTestAlert", "indirect"), ("NtYieldExecution", "indirect")]
    assert base.stop == "thread function returned"


def test_int2e_counts_as_system_call():
    (base,) = trace("mov r10,-1\nmov eax,{NtTestAlert}\nint 0x2e\nret")
    assert calls(base) == [("NtTestAlert", "direct")]


def test_guard_dispatch_needs_no_bitmap():
    code = """
    sub rsp, 0x28
    lea rcx, [target]
    mov edx, 5
    mov rax, {&CallGuarded}
    call rax
    mov ecx, eax
    mov rax, {&Sleep}
    call rax
    add rsp, 0x28
    ret
    target: lea eax, [rcx+2]
    ret
    """
    (base,) = trace(code)
    assert [e.detail for e in base.events if e.name == "NtDelayExecution"] == ["7 ms (skipped)"]


def test_avx_in_library_code():
    code = f"""
    sub rsp, 0x28
    mov rcx, {CONTEXT:#x}
    lea rdx, [data]
    mov rax, {{&Copy32}}
    call rax
    mov r10, -1
    mov rdx, rax
    mov eax, {{NtTestAlert}}
    syscall
    add rsp, 0x28
    ret
    data: db "0123456789abcdef0123456789ABCDEF"
    """
    (base,) = trace(code)
    assert base.stop == "thread function returned"
    assert base.events[0].result == "0xffff"  # vpcmpeqb/vpmovmskb of equal data


def test_paged_out_library_call_is_cut_short():
    code = """
    push rbx
    push r14
    sub rsp, 0x28
    mov r14, 0x1234
    mov rax, {&PagedOut}
    call rax
    mov ecx, r14d
    mov rax, {&Sleep}
    call rax
    add rsp, 0x28
    pop r14
    pop rbx
    ret
    """
    (base,) = trace(code)
    first = base.events[0]
    assert first.name == "kernel32.dll!PagedOut" and "cut short" in first.result and first.basis == "assumed"
    assert f"{0x1234} ms (skipped)" in [e.detail for e in base.events]
    assert base.stop == "thread function returned"


WS2_32 = 0x75000000  # low enough for 32-bit programs as well


def add_ws2_32(source):
    """gethostbyname, whose second half is paged out."""
    image = fakewin.make_pe("ws2_32.dll", asm("bits 32\nmov eax, [esp+4]\ncall $+0x1000\nret 4").ljust(0x1001, b"\xc3"), {"gethostbyname": 0x1000})
    source.modules.append(fakewin.Module(WS2_32, len(image), "ws2_32.dll"))
    source.add_region(fakewin.Region(WS2_32, WS2_32 + len(image), "PAGE_EXECUTE_WRITECOPY", False, "\\Windows\\System32\\ws2_32.dll"), image)
    del source.data[WS2_32 + 0x2000]


@pytest.mark.parametrize("host, known", [("192.0.2.7", True), ("c2.example", False), ("1.2.3", False), ("192.0.2.7.example", False)])
def test_cut_short_lookup_of_an_address(host, known):
    """A dotted address needs no server, so its lookup has a known result.  A name has none."""
    (base,) = trace(f"""
    sub rsp, 0x28
    lea rcx, [host]
    mov eax, {WS2_32 + 0x1000:#x}
    call rax
    xor ecx, ecx
    test rax, rax
    jz done
    cmp dword [rax+0x10], 0x00040002  ; AF_INET, 4 bytes
    jne done
    mov rdx, [rax+8]
    cmp qword [rdx], 0           ; no aliases
    jne done
    mov rdx, [rax]
    cmp byte [rdx], '1'          ; the name
    jne done
    mov rdx, [rax+0x18]
    cmp qword [rdx+8], 0         ; one address
    jne done
    mov rdx, [rdx]
    movzx ecx, word [rdx+2]
    done:
    mov rax, {{&Sleep}}
    call rax
    add rsp, 0x28
    ret
    host: db "{host}", 0
    """, prepare=add_ws2_32)  # fmt: skip
    lookup = base.events[0]
    assert lookup.name == "ws2_32.dll!gethostbyname" and "cut short" in lookup.result and lookup.basis == "assumed"
    assert ("address taken from the argument" in lookup.result) == known
    slept = int.from_bytes(bytes([2, 7]), "little") if known else 0
    assert f"{slept} ms (skipped)" in [e.detail for e in base.events]
    assert base.stop == "thread function returned"


def test_paged_out_injected_code_stops():
    (base,) = trace(f"mov rax, {CONTEXT + 0x5000:#x}\njmp rax")
    assert "not mapped" in base.stop


def test_unrecovered_register_is_named():
    source = FakeProcess(asm("mov rax, [r14+0x10]\nret"))
    regs = source.start() | {"r14": engine.poison(14)}
    (base,) = explore.explore(engine.Process(source), engine.State(regs, last_unbacked=INJECTED), 0)
    assert base.stop.startswith("needs r14")


def test_time_is_deterministic_and_follows_sleep():
    code = """
    push rbx
    sub rsp, 0x20
    mov rax, {&Ticks}
    call rax
    mov rbx, rax
    mov ecx, 1000
    mov rax, {&Sleep}
    call rax
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, rbx
    mov rcx, 3000000             ; ticks per ms
    xor edx, edx
    div rcx
    mov ecx, eax
    mov rax, {&Sleep}
    call rax
    add rsp, 0x20
    pop rbx
    ret
    """
    (first,), (second,) = trace(code), trace(code)
    assert first.events == second.events
    assert [e.detail for e in first.events if e.kind == "syscall"] == ["1000 ms (skipped)"] * 2


def test_self_modifying_code_and_extracted_layer():
    code = """
    sub rsp, 0x58
    mov qword [rsp+0x50], 0      ; base
    mov qword [rsp+0x48], 0x1000 ; size
    mov r10, -1
    lea rdx, [rsp+0x50]
    xor r8d, r8d
    lea r9, [rsp+0x48]
    mov dword [rsp+0x28], 0x3000
    mov dword [rsp+0x30], 0x40
    mov eax, {NtAllocateVirtualMemory}
    syscall
    mov rdi, [rsp+0x50]
    mov dword [rdi], 0xC3AAB890  ; nop; mov eax, ..; ret (broken on purpose)
    mov rax, 0x000000C3C0FF9090
    mov [rdi], rax
    call rdi
    mov dword [rdi], 0x9090C390  ; rewrite and run again
    call rdi
    add rsp, 0x58
    ret
    """
    (base,) = trace(code)
    assert base.stop == "thread function returned"
    assert [(a.kind, a.data[:4]) for a in base.artifacts] == [("code", b"\x90\xc3\x90\x90")]


def test_injection_into_a_process_from_the_image():
    """The process list and PIDs come from the image, so targets resolve."""
    code = f"""
    sub rsp, 0x68
    mov r10d, 5
    mov rdx, {CONTEXT:#x}+0x100
    mov r8d, 0xe00
    xor r9d, r9d
    mov eax, {{NtQuerySystemInformation}}
    syscall
    mov rbx, {CONTEXT:#x}+0x100
    next: mov eax, [rbx]
    add rbx, rax                 ; second entry
    mov rcx, [rbx+0x40]
    cmp dword [rcx], 0x00780065  ; L"ex"
    jne next
    mov rax, [rbx+0x50]
    mov [rsp+0x50], rax
    mov qword [rsp+0x58], 0
    lea r10, [rsp+0x40]
    mov edx, 0x1fffff
    xor r8d, r8d
    lea r9, [rsp+0x50]
    mov eax, {{NtOpenProcess}}
    syscall
    mov r10, [rsp+0x40]
    mov rdx, 0x12340000
    lea r8, [message]
    mov r9d, 7
    mov qword [rsp+0x28], 0
    mov eax, {{NtWriteVirtualMemory}}
    syscall
    add rsp, 0x68
    ret
    message: db "payload"
    """
    (base,) = trace(code)
    listing, opened, written = [e for e in base.events if e.kind == "syscall"]
    assert (listing.result, listing.basis) == ("SUCCESS", "image")
    assert (opened.target, opened.basis) == ("pid 1000", "image") and "explorer.exe" in opened.detail
    assert (written.target, written.basis) == ("pid 1000", "assumed")
    assert base.artifacts[0].kind == "remote-memory" and base.artifacts[0].data == b"payload"


AFD = """
    sub rsp, 0xa8
    mov qword [rsp+0x60], 0x30
    lea rax, [name]
    mov [rsp+0x70], rax
    mov qword [rsp+0x68], 0
    mov qword [rsp+0x78], 0x40
    lea r10, [rsp+0x90]          ; handle
    mov edx, 0xc0140000
    lea r8, [rsp+0x60]
    lea r9, [rsp+0x98]
    mov qword [rsp+0x40], 3      ; open or create
    mov eax, {NtCreateFile}
    syscall
    mov rbx, [rsp+0x90]
    mov eax, 0x12007             ; connect
    lea rcx, [peer]
    mov edx, 40
    call control
    test eax, eax
    js out
    mov eax, 0x1201f             ; send
    lea rcx, [sendinfo]
    mov edx, 24
    call control
    out: add rsp, 0xa8
    ret
    control:
    sub rsp, 0x68
    mov [rsp+0x30], rax
    mov [rsp+0x38], rcx
    mov [rsp+0x40], rdx
    lea rax, [rsp+0x58]
    mov [rsp+0x28], rax
    mov qword [rsp+0x48], 0
    mov qword [rsp+0x50], 0
    mov r10, rbx
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov eax, {NtDeviceIoControlFile}
    syscall
    add rsp, 0x68
    ret
    align 8
    name: dw 30, 30
    dd 0
    dq text
    text: dw '\\','D','e','v','i','c','e','\\','A','f','d','\\','E','n','d'
    align 8
    peer: dq 0, 0, 0
    db 2, 0, 0x01, 0xBB, 192, 0, 2, 7, 0,0,0,0,0,0,0,0
    buffers: dd 5, 0
    dq hello
    sendinfo: dq buffers
    dd 1, 0, 0, 0
    hello: db "hello"
"""


def test_network_branch_shows_what_would_be_sent():
    base, branch = trace(AFD, branches=4)
    assert [(e.target, e.result) for e in base.events if e.detail == "connect"] == [("192.0.2.7:443", "CONNECTION_REFUSED")]
    assert not base.artifacts
    assert branch.question.choice == "host accepts"
    assert [(a.kind, a.target, a.data) for a in branch.artifacts] == [("network", "192.0.2.7:443", b"hello")]


def loader(flags=0):
    """Connects, says hello, receives a length and then that much code, and runs it.
    All socket calls go through one wrapper."""
    receive = f"""
    mov eax, 0x12017
    lea rcx, [lengthinfo]
    mov edx, 24
    call control
    mov eax, [{CONTEXT:#x}]
    mov [rsp+0x68], rax
    mov qword [rsp+0x60], 0
    mov r10, -1
    lea rdx, [rsp+0x60]
    xor r8d, r8d
    lea r9, [rsp+0x68]
    mov dword [rsp+0x28], 0x3000
    mov dword [rsp+0x30], 0x40
    mov eax, {{NtAllocateVirtualMemory}}
    syscall
    test eax, eax
    js out
    mov rax, [rsp+0x60]
    mov [{CONTEXT:#x}+0x48], rax
    mov dword [{CONTEXT:#x}+0x40], 0x1000
    mov eax, 0x12017
    lea rcx, [codeinfo]
    mov edx, 24
    call control
    call [{CONTEXT:#x}+0x48]
    mov ecx, eax
    mov rax, {{&Sleep}}
    call rax
    out: add rsp, 0xa8"""
    data = f"""
    lengthbuffer: dd 4, 0
    dq {CONTEXT:#x}
    lengthinfo: dq lengthbuffer
    dd 1, 0, {flags}, 0
    codeinfo: dq {CONTEXT:#x}+0x40
    dd 1, 0, 0, 0
    hello: db "hello\""""
    return AFD.replace("    out: add rsp, 0xa8", receive).replace('    hello: db "hello"', data)


STAGE = bytes.fromhex("b8d2040000c3")  # mov eax, 1234; ret


def test_supplied_reply_reaches_the_second_stage():
    base, branch = trace(loader(), branches=4, reply=struct.pack("<I", 0x1000) + STAGE)
    assert base.stop == branch.stop == "thread function returned"  # not taken for a loop
    received = [(e.basis, e.detail) for e in branch.events if e.action == "recv"]
    assert received == [("supplied", "recv got=0x4 at 0x0"), ("supplied", "recv got=0x6 at 0x4")]
    assert {"send", "recv"} <= {e.action for e in branch.new}  # not hidden behind the known connect
    assert "1234 ms (skipped)" in [e.detail for e in branch.events]
    assert {a.kind: a.data for a in branch.artifacts} == {"network": b"hello", "code": STAGE}


def test_without_a_reply_the_loader_gets_placeholder_data():
    traces = trace(loader(), branches=4)
    assert "host answers" in [t.question.choice for t in traces[1:]]
    assert not any(a.kind == "code" for t in traces for a in t.artifacts)


def test_peek_does_not_consume_the_reply():
    _, branch = trace(loader(flags=0x80), branches=4, reply=struct.pack("<I", 0x1000) + STAGE)
    assert [e.detail for e in branch.events if e.action == "recv"] == ["peek got=0x4 at 0x0", "recv got=0xa at 0x0"]


def test_reply_ends_with_a_closed_connection():
    _, branch = trace(loader(), branches=4, reply=b"")
    assert [e.detail for e in branch.events if e.action == "recv"] == ["recv got=0x0 at 0x0"]


def test_writing_in_chunks_is_not_a_loop():
    """Six different writes through one buffer, then the same write until the loop limit."""
    code = f"""
    push rbx
    sub rsp, 0x50
    mov ebx, 6
    next: mov [{CONTEXT:#x}], rbx
    mov r10d, 0x44
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    lea rax, [rsp+0x40]
    mov [rsp+0x28], rax
    mov qword [rsp+0x30], {CONTEXT:#x}
    mov qword [rsp+0x38], 8
    mov eax, {{NtWriteFile}}
    syscall
    cmp ebx, 1
    je next
    dec ebx
    jmp next
    """
    (base,) = trace(code)
    assert base.stop == "loop: same call 4 times"
    assert [a.data[0] for a in base.artifacts] == [6, 5, 4, 3, 2, 1, 1, 1, 1]


@pytest.mark.parametrize("padding", [0, *range(0xFB0, 0xFF8, 6)])
def test_long_avx_instructions(padding):
    """Unicorn ends a block four bytes into these.  The paddings put them across two pages."""
    code = f"""
    mov rcx, {CONTEXT:#x}
    xor eax, eax
    jmp start
    times {padding} nop
    start:
    mov edx, 0x5a
    movd xmm0, edx
    vpbroadcastb ymm0, xmm0
    vinsertf128 ymm0, ymm0, xmm0, 1
    vmovdqu [rcx+rax*8+0x123], ymm0
    vmovdqu ymm1, [rcx+rax*8+0x123]
    vpmovmskb eax, ymm1
    vextracti128 [rcx], ymm1, 1
    vzeroupper
    mov eax, [rcx]
    ret
    """
    source = FakeProcess(asm(f"org {INJECTED:#x}\n" + code))
    run = engine.Engine(engine.Process(source), engine.State(source.start(), last_unbacked=INJECTED)).run()
    assert run.stop == "thread function returned"
    assert run.reg("rax") == 0x5A5A5A5A
    assert run.read(CONTEXT + 0x123, 33) == b"\x5a" * 32 + b"\0"


def test_duplicated_process_handle_still_means_this_process():
    """Winsock duplicates pseudo handles when a thread first uses it."""
    code = """
    sub rsp, 0x58
    mov r10, -1
    mov rdx, -1
    mov r8, -1
    lea r9, [rsp+0x50]
    mov qword [rsp+0x28], 0
    mov qword [rsp+0x30], 0
    mov qword [rsp+0x38], 2
    mov eax, {NtDuplicateObject}
    syscall
    mov r10, [rsp+0x50]
    xor edx, edx
    mov eax, {NtTerminateProcess}
    syscall
    """
    (base,) = trace(code)
    assert [e.result for e in base.events if e.kind == "syscall"] == ["SUCCESS", "SUCCESS"]
    assert base.stop == "process exited"


def test_limits():
    (spin,) = trace("jmp $", engine.Limits(blocks=5000))
    assert spin.stop == "instruction budget used up"
    (loop,) = trace("mov r10,-1\nagain: mov eax,{NtTestAlert}\nsyscall\njmp again")
    assert loop.stop.startswith("loop") and len(calls(loop)) == 4
    (null,) = trace("xor eax,eax\njmp rax")
    assert "0x0 is not mapped" in null.stop
    (crash,) = trace("int3")
    assert crash.stop.startswith("exception: breakpoint")


def repeat(body, last):
    """Code that makes the same system call over and over, runs ``body`` after each and returns after the last one."""
    return f"""
    push rbx
    sub rsp, 0x40
    xor ebx, ebx
    next:
    mov r10, -1
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov eax, {{NtTestAlert}}
    syscall
    inc ebx
    {body}
    cmp ebx, {last}
    jne next
    add rsp, 0x40
    pop rbx
    ret
    """


SYSTEM_CALL, LIBRARY_CALL = "mov eax, {NtYieldExecution}\nsyscall", "mov rax, {&Ticks}\ncall rax"


@pytest.mark.parametrize("news", [SYSTEM_CALL, LIBRARY_CALL], ids=["system call", "library call"])
def test_something_new_in_between_is_no_loop(news):
    """One web request prepares its socket with four equal calls, but does other things in between."""
    news = f"cmp ebx, 3\njne old\n{news}\nold:"
    again = ("NtTestAlert", "direct")
    (base,) = trace(repeat(news, last=5))
    assert base.stop == "thread function returned" and calls(base).count(again) == 5
    (loop,) = trace(repeat(news, last=0))  # after the third call there is nothing new any more
    assert loop.stop == "loop: same call 4 times" and calls(loop).count(again) == 6


def test_a_loop_of_several_calls_ends_as_soon_as_one_call_comes_for_the_fourth_time():
    (loop,) = trace(repeat(f"{SYSTEM_CALL}\n{LIBRARY_CALL}", last=0))
    assert loop.stop == "loop: same call 4 times" and [n for n, _ in calls(loop)].count("NtTestAlert") == 4
    assert calls(loop)[-1][0] == "NtTestAlert"


def test_the_same_call_from_another_depth_of_the_stack_is_no_loop():
    """A library function has one place for the call, and uses it for different reasons."""
    code = """
    push rbx
    xor ebx, ebx
    next:
    call ask
    sub rsp, 0x20
    call ask
    add rsp, 0x20
    inc ebx
    cmp ebx, {last}
    jne next
    pop rbx
    ret
    ask: mov r10, -1
    mov eax, {NtTestAlert}
    syscall
    nop
    ret
    """
    (base,) = trace(code.replace("{last}", "3"))
    assert base.stop == "thread function returned" and len(calls(base)) == 6
    (loop,) = trace(code.replace("{last}", "0"))
    assert loop.stop == "loop: same call 4 times" and len(calls(loop)) == 7


OPEN_FILE = """
    lea rcx, [name]
    lea rdx, [string]
    mov [rdx+8], rcx
    lea r8, [attributes]
    mov [r8+16], rdx
    lea r10, [rsp+0x20]
    mov edx, 0x100000
    lea r9, [rsp+0x30]
    mov eax, {NtOpenFile}
    syscall"""
FILE_NAME = """
    align 8
    name: dw "A"
    align 8
    string: dw 2, 2
    dd 0
    dq 0
    attributes: dq 48, 0, 0, 0, 0, 0"""


def test_something_new_every_time_ends_at_the_event_limit():
    code = repeat(f"inc word [name]\n{OPEN_FILE}", last=0) + FILE_NAME
    (base,) = trace(code, engine.Limits(syscalls=30), protection="PAGE_EXECUTE_READWRITE")
    assert base.stop == "event limit reached" and len(base.events) == 31
    assert len({e.target for e in base.events if e.name == "NtOpenFile"}) == 15


WAIT = """
    xor edx, edx
    lea r8, [rsp+0x90]
    mov qword [r8], -10000000
    mov eax, {NtWaitForSingleObject}
    syscall"""


@pytest.mark.parametrize("wait", ["", WAIT], ids=["close", "wait and close"])
def test_a_loop_that_makes_timers_is_still_a_loop(wait):
    """The timers have no names.  Only the model numbers them, so the second one is nothing new."""
    code = f"""
    sub rsp, 0xA8
    next:
    lea r10, [rsp+0x80]
    mov edx, 0x1F0003
    xor r8d, r8d
    mov r9d, 1
    mov eax, {{NtCreateTimer}}
    syscall
    mov r10, [rsp+0x80]
    lea rdx, [rsp+0x90]
    mov qword [rdx], -10000000
    xor r8d, r8d
    xor r9d, r9d
    mov [rsp+0x28], r8
    mov [rsp+0x30], r8
    mov [rsp+0x38], r8
    mov eax, {{NtSetTimer}}
    syscall
    mov r10, [rsp+0x80]
    {wait}
    mov r10, [rsp+0x80]
    mov eax, {{NtClose}}
    syscall
    jmp next
    """
    (base,) = trace(code, branches=12)
    assert base.stop == "loop: same call 4 times" and [n for n, _ in calls(base)].count("NtCreateTimer") == 4
    assert [e.target for e in base.events if e.name == "NtSetTimer"] == ["<timer 1>", "<timer 2>", "<timer 3>"]


@pytest.mark.parametrize("wait", ["", WAIT], ids=["close", "wait and close"])
def test_a_loop_that_makes_threads_is_still_a_loop(wait):
    """All threads begin at one address.  Only the model numbers them, so the second one is nothing new."""
    code = f"""
    push rbx
    sub rsp, 0xA0
    next:
    lea r10, [rsp+0x80]
    mov edx, 0x1FFFFF
    xor r8d, r8d
    mov r9, -1
    lea rax, [entry]
    mov [rsp+0x28], rax
    xor eax, eax
    mov [rsp+0x30], rax
    mov [rsp+0x38], rax
    mov [rsp+0x40], rax
    mov [rsp+0x48], rax
    mov [rsp+0x50], rax
    mov [rsp+0x58], rax
    mov eax, {{NtCreateThreadEx}}
    syscall
    mov r10, [rsp+0x80]
    {wait}
    mov r10, [rsp+0x80]
    mov eax, {{NtClose}}
    syscall
    jmp next
    entry: ret
    """
    base, *others = trace(code, branches=12)
    assert base.stop == "loop: same call 4 times" and [n for n, _ in calls(base)].count("NtCreateThreadEx") == 4
    assert len({e.target for e in base.events if e.name == "NtClose"}) == 3
    assert {t.stop for t in others} <= {base.stop} and len(others) == (3 if wait else 0)


def test_library_calls_do_not_use_up_the_limit_of_system_calls():
    """A program may take a lock for every character it looks at, long before it connects."""
    lock = f"mov esi, 20\nlock_it: {LIBRARY_CALL}\ndec esi\njnz lock_it"
    body = f"{lock}\ninc word [name]\n{OPEN_FILE}"  # 22 lines for every round, 2 of them are system calls
    (base,) = trace(repeat(body, last=10) + FILE_NAME, engine.Limits(syscalls=30), protection="PAGE_EXECUTE_READWRITE")
    assert base.stop == "thread function returned" and len(base.events) == 221 and len(calls(base)) == 20
    for endless in trace(repeat(body, last=0) + FILE_NAME, engine.Limits(syscalls=30), branches=1, protection="PAGE_EXECUTE_READWRITE"):
        assert endless.stop == "event limit reached" and len(calls(endless)) == 30  # every trace has its own limit


def test_library_calls_alone_come_to_an_end():
    code = f"sub rsp, 0x28\nnext: {LIBRARY_CALL}\njmp next"
    for limits, stop in ((engine.Limits(events=100), "event limit reached"), (engine.Limits(blocks=100), "instruction budget used up"),
                         (engine.Limits(seconds=0), "time limit reached")):  # fmt: skip
        (base,) = trace(code, limits)
        assert base.stop == stop and base.events[0].name == "kernel32.dll!Ticks"
        assert len(base.events) == 101 or not stop.startswith("event")


def test_what_happened_before_a_branch_is_not_new_in_it():
    code = repeat(f"cmp ebx, 3\njne old\n{OPEN_FILE}\nold:", last=0) + FILE_NAME
    base, branch = trace(code, branches=1, protection="PAGE_EXECUTE_READWRITE")
    assert [n for n, _ in calls(base)] == ["NtTestAlert"] * 3 + ["NtOpenFile"] + ["NtTestAlert"] * 3
    assert branch.question.choice == "file exists" and calls(branch) == calls(base)[3:]


def test_hostile_sizes_do_not_hang():
    code = """
    sub rsp, 0x58
    mov qword [rsp+0x50], 0
    mov rax, {size}
    mov [rsp+0x48], rax
    mov r10, -1
    lea rdx, [rsp+0x50]
    xor r8d, r8d
    lea r9, [rsp+0x48]
    mov dword [rsp+0x28], 0x3000
    mov dword [rsp+0x30], 0x40
    mov eax, {NtAllocateVirtualMemory}
    syscall
    mov rdi, [rsp+0x50]
    touch: mov byte [rdi], 1
    add rdi, 0x1000
    jmp touch
    """
    began = time.monotonic()
    (huge,) = trace(code.replace("{size}", str(1 << 45)))
    assert huge.events[0].result == "NO_MEMORY"
    (large,) = trace(code.replace("{size}", str(1 << 29)), engine.Limits(pages=2000))
    assert large.stop == "memory limit reached"
    assert time.monotonic() - began < 10


def test_memory_of_a_trace_that_is_over_is_free_for_the_next_one(monkeypatch):
    """Python would keep it for a while, and Linux gives a process 65530 memory maps.  Unicorn takes two for a page."""
    counts = count_pages(monkeypatch)
    touch = f"mov ebx, 100\nmov rdi, {CONTEXT:#x}\ntouch: mov [rdi], ebx\nadd rdi, 0x1000\ndec ebx\njnz touch\n"
    prepare = lambda source: source.data.update({CONTEXT + (i << 12): bytes(4096) for i in range(100)})  # noqa: E731
    base, *branches = trace(touch + MESSAGE_LOOP, prepare=prepare, branches=3)
    assert len(branches) == 3 and len(base.final.pages) >= 100  # was read before
    assert 100 < max(counts) < 200 and counts[-1] == 0
    assert 2 * 2 * engine.Limits().pages < 65530 * 3 // 4  # a trace, the copy that looks at a loop, and all the rest


@pytest.mark.parametrize("where", ["hook", "system call", "start"])
def test_system_has_no_memory_left(monkeypatch, where):
    """That is not an invalid access of the program, and no reason to end without any result."""
    add = unicorn.Uc.mem_map

    def full(uc, address, *rest):
        if address == CONTEXT:
            raise unicorn.UcError(unicorn.UC_ERR_NOMEM)
        add(uc, address, *rest)

    monkeypatch.setattr(unicorn.Uc, "mem_map", full)
    ask = f"""
    sub rsp, 0x38
    mov r10, -1
    mov edx, 7
    mov r8, {CONTEXT:#x}
    mov r9d, 8
    mov qword [rsp+0x28], 0
    mov eax, {{NtQueryInformationProcess}}
    syscall
    """
    if where == "start":
        source = FakeProcess(b"\x0f\x05\xc3")
        run = engine.Engine(engine.Process(source), engine.State(source.start(), {CONTEXT: bytes(4096)})).run("debugger present")
        assert [e.kind for e in run.events] == ["stop"]  # and does not answer the call
    else:
        (run,) = trace(ask if where == "system call" else f"mov eax, [{CONTEXT:#x}]\nret")
    assert run.stop == "memory limit reached"


def test_unknown_system_call_fails_and_says_so():
    (base,) = trace("mov r10,-1\nmov eax,0x1ff\nsyscall\nret")
    event = base.events[0]
    assert (event.name, event.result, event.basis) == ("syscall 0x1ff", "NOT_IMPLEMENTED", "unmodelled")


def test_branch_equals_a_run_that_had_the_answer_from_the_start():
    """Continuing from a snapshot must not differ from one uninterrupted run."""
    source = fakewin.demo_process()
    process = engine.Process(source)
    base, branch = explore.explore(process, engine.State(source.start(), last_unbacked=INJECTED), 4)

    class Straight(engine.Engine):
        def _call(self, choice=None):
            super()._call("file exists" if not self.events else choice)

    whole = Straight(process, engine.State(source.start(), last_unbacked=INJECTED), explore=False).run()
    assert whole.events == branch.events and whole.artifacts == branch.artifacts
    assert whole.blocks > 100


def test_demo_second_stage():
    source = fakewin.demo_process()
    state = engine.State(source.start(), last_unbacked=INJECTED)
    before = dict(source.data)
    base, branch = explore.explore(engine.Process(source), state)
    assert {e.name for e in base.events if e.kind == "syscall"} == {"NtOpenFile", "NtDelayExecution"}
    kinds = {a.kind: a.data for a in branch.artifacts}
    assert kinds == {"file": b"Thaw demo: second stage ran\r\n", "code": bytes.fromhex("b8d2040000c3")}
    assert source.data == before  # the image is never modified


def test_every_handler_survives_garbage_arguments():
    """Hostile code controls every argument; no value may crash the plugin."""
    values = [0, 1, 0x7FFFFFFF, CONTEXT, (1 << 64) - 1, (1 << 47) + 5, INJECTED, 0xFFFFFFFF00000005]
    source = FakeProcess(asm("ret"))
    process = engine.Process(source)
    for name in kernel.HANDLERS:
        for value in values:
            for choice in (None, "x"):
                run = engine.Engine(process, engine.State(source.start(), last_unbacked=INJECTED))
                call = kernel.Call(name, run, [value] * 12, choice)
                for index in kernel.NARROW.get(name, ()):
                    call.args[index] &= 0xFFFFFFFF
                kernel.alternatives(call)
                kernel.answer(call)


def test_every_call_is_in_one_file():
    """The tables are merged by name; a second entry would silently replace the first."""
    for table in ("HANDLERS", "NARROW"):
        assert sum(len(getattr(part, table)) for part in kernel.PARTS) == len(getattr(kernel, table))


def test_exports_survive_garbage():
    source = FakeProcess(b"\xc3")
    import random

    rng = random.Random(0)
    for _ in range(200):
        page = bytearray(source.data[NTDLL])
        for _ in range(20):
            page[rng.randrange(0x3C, 0x200)] = rng.randrange(256)
        data = dict(source.data) | {NTDLL: bytes(page)}
        read = lambda a, n: (data[a & ~0xFFF] + data.get((a & ~0xFFF) + 0x1000, bytes(4096)))[a & 0xFFF :][:n] if a & ~0xFFF in data else None  # noqa: E731
        pe.exports(read, NTDLL), pe.guard_pointers(read, NTDLL), pe.read_only_ranges(read, NTDLL)


if __name__ == "__main__":
    pytest.main([__file__])


MESSAGE_LOOP = """
    push rbx
    sub rsp, 0x60
    next:
    lea r10, [rsp+0x28]
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov eax, {NtUserGetMessage}
    syscall
    test eax, eax
    jle quit
    cmp dword [rsp+0x30], 0x113
    jne next
    mov eax, {NtTestAlert}       ; the timer arrived
    syscall
    jmp next
    quit:
    mov eax, {NtYieldExecution}  ; WM_QUIT
    syscall
    add rsp, 0x60
    pop rbx
    ret
"""


def test_message_loop_waits_and_a_branch_delivers_a_timer():
    base, branch = trace(MESSAGE_LOOP, branches=1)
    assert [n for n, _ in calls(base)] == ["NtUserGetMessage"] and base.stop == "thread waits for a window message"
    assert branch.question.choice == "timer message arrives"
    assert [n for n, _ in calls(branch)] == ["NtUserGetMessage", "NtTestAlert", "NtUserGetMessage"]
    assert branch.events[0].basis == kernel.FORCED


def frozen_in(name, argument=0):
    """A thread that was inside the regular stub of ``name`` when the image was taken."""
    source = FakeProcess(b"\xc3")
    state = engine.State(source.start())
    state.regs.update(rip=source.ntdll[name] + 0x14, rax=0, r10=argument)
    process = engine.Process(source)
    assert process.waiting_in(state) == name
    return explore.explore(process, state, 1)


def test_a_wait_for_data_does_not_return_without_data():
    """Success without a work item would send a thread pool worker to a wild address."""
    for name in ("NtWaitForWorkViaWorkerFactory", "NtRemoveIoCompletion"):
        (base,) = frozen_in(name)
        assert calls(base) == [(name, "ntdll")] and "thread waits for" in base.stop


def test_a_pending_message_call_is_repeated():
    base, branch = frozen_in("NtUserGetMessage", CONTEXT)
    assert base.stop == "thread waits for a window message" and base.events[0].basis == "image"
    assert branch.events[0].result == "0x00000001" and branch.stop == "thread function returned"


def test_other_waits_still_succeed():
    for name in ("NtDelayExecution", "NtUserWaitMessage"):
        traces = frozen_in(name)
        assert calls(traces[0]) == [] and traces[0].stop == "thread function returned"


def test_every_kind_of_message_gets_its_own_branch():
    traces = trace(MESSAGE_LOOP, branches=3)
    assert [t.question.choice for t in traces[1:]] == [*kernel.MESSAGES, kernel.QUIT] or len(traces) == 4
    by_choice = {t.question.choice: [n for n, _ in calls(t)] for t in trace(MESSAGE_LOOP, branches=12)[1:]}
    assert "NtTestAlert" in by_choice["timer message arrives"]
    assert "NtYieldExecution" in by_choice[kernel.QUIT]


PEEK_LOOP = """
    %macro peek 1                ; the message goes to rsp+0x40
    lea r10, [rsp+0x40]
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov dword [rsp+0x28], %1
    mov eax, {NtUserPeekMessage}
    syscall
    %endmacro
    sub rsp, 0x88
    next:
    peek 0                       ; PM_NOREMOVE
    test eax, eax
    jz idle
    peek 1                       ; PM_REMOVE
    test eax, eax
    jz next
    cmp dword [rsp+0x48], 0x12   ; WM_QUIT
    je quit
    cmp dword [rsp+0x48], 0x113
    jne next
    mov eax, {NtTestAlert}       ; the timer arrived
    syscall
    jmp next
    idle:
    mov eax, {NtUserWaitMessage}
    syscall
    cmp eax, 1
    je next
    int3
    quit:
    mov rax, [rsp+0x50]          ; the exit code
    add rsp, 0x88
    ret
"""


def test_a_loop_that_looks_before_it_waits():
    """What ends the wait, or what the code only looked at, is still in the queue when the code asks for it."""
    base, *branches = trace(PEEK_LOOP, branches=12)
    peek, wait, one, timer, key = "NtUserPeekMessage", "NtUserWaitMessage", "0x00000001", *kernel.MESSAGES
    done = lambda t: [(e.name, e.result, e.basis) for e in t.events if e.kind == "syscall"]  # noqa: E731
    idle = [(peek, "SUCCESS", "assumed"), (wait, "PENDING", "assumed")]
    seen, alert = (peek, one, "assumed"), ("NtTestAlert", "SUCCESS", "assumed")
    assert done(base) == idle and base.stop == "thread waits for a window message"
    assert {(t.question.name, t.question.choice): (done(t), t.stop) for t in branches} == {
        (peek, timer): ([(peek, one, "forced"), seen, alert, *idle], base.stop),
        (peek, key): ([(peek, one, "forced"), seen, *idle], base.stop),
        (peek, kernel.QUIT): ([(peek, one, "forced"), seen], "thread function returned"),
        (wait, timer): ([(wait, one, "forced"), seen, seen, alert, *idle], base.stop),
        (wait, key): ([(wait, one, "forced"), seen, seen, *idle], base.stop),
        (wait, kernel.QUIT): ([(wait, one, "forced"), seen, seen], "thread function returned"),
    }
    assert {e.detail for t in branches for e in t.events if e.basis == "forced"} == {"message 0x113", "message 0x100", "WM_QUIT"}


def test_a_program_that_tells_itself_to_quit():
    """Its loop ends without a question: nobody else has to do anything for that."""
    post = "mov r10, 0x5FFFFFFFE\n mov eax, {NtUserPostQuitMessage}\n syscall\n"  # only the lower half counts
    (base,) = trace(post + PEEK_LOOP, branches=12)
    peek = ("NtUserPeekMessage", "0x00000001", "assumed", "WM_QUIT")
    assert [(e.name, e.result, e.basis, e.detail) for e in base.events if e.kind == "syscall"] == [
        ("NtUserPostQuitMessage", "0x00000001", "image", "exit code 0xfffffffe"), peek, peek]  # fmt: skip
    assert base.stop == "thread function returned" and base.final.regs["rax"] == 0xFFFFFFFE
    # The loop that only takes messages: the thread quits once the timer has arrived
    code = MESSAGE_LOOP.replace("mov eax, {NtTestAlert} ", "xor r10d, r10d\n mov eax, {NtUserPostQuitMessage} ")
    base, *branches = trace(code, branches=12)
    get, (quits,) = "NtUserGetMessage", [t for t in branches if t.question.choice == "timer message arrives"]
    assert base.stop == "thread waits for a window message" and len(branches) == 3
    assert [(e.name, e.detail) for e in quits.events if e.kind == "syscall"] == [
        (get, "message 0x113"), ("NtUserPostQuitMessage", "exit code 0x0"), (get, "WM_QUIT"), ("NtYieldExecution", "")]  # fmt: skip


MIXED_LOOP = """
    sub rsp, 0x88
    mov qword [rsp+0x38], 0x40   ; a handle from the image
    next:
    mov r10d, 1
    lea rdx, [rsp+0x38]
    mov r8d, %d                  ; milliseconds
    mov r9d, 0x4FF               ; QS_ALLINPUT
    mov dword [rsp+0x28], 0
    mov eax, {NtUserMsgWaitForMultipleObjectsEx}
    syscall
    test eax, eax
    jz object
    cmp eax, 1
    jne quit                     ; the time is over
    look:
    lea r10, [rsp+0x40]
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov dword [rsp+0x28], 1      ; PM_REMOVE
    mov eax, {NtUserPeekMessage}
    syscall
    test eax, eax
    jz next
    cmp dword [rsp+0x48], 0x12   ; WM_QUIT
    jne look
    quit:
    add rsp, 0x88
    ret
    object:
    mov eax, {NtTestAlert}
    syscall
    jmp next
"""


@pytest.mark.parametrize("limit, idle, stop", [(-1, ("PENDING", "assumed"), "thread waits for an object or a window message"),
                                               (50, ("TIMEOUT", "assumed"), "thread function returned")])  # fmt: skip
def test_a_loop_that_waits_for_an_object_and_messages(limit, idle, stop):
    """Whatever ends the wait is there when the code looks for it, and the trace does not go around in circles."""
    base, *branches = trace(MIXED_LOOP % limit, branches=12)
    wait, peek = "NtUserMsgWaitForMultipleObjectsEx", "NtUserPeekMessage"
    done = lambda t: [(e.name, e.result, e.basis) for e in t.events if e.kind == "syscall"]  # noqa: E731
    assert done(base) == [(wait, *idle)] and base.stop == stop
    found = {t.question.choice: t for t in branches if t.question.name == wait and "." not in t.label}
    assert list(found) == [*kernel.MESSAGES, kernel.QUIT, "object signaled"]
    taken = [(wait, "0x00000001", "forced"), (peek, "0x00000001", "assumed")]
    for choice, number in (("timer message arrives", "0x113"), ("key press arrives", "0x100")):
        assert done(found[choice]) == [*taken, (peek, "SUCCESS", "assumed"), (wait, *idle)]
        assert [e.detail for e in found[choice].events[:2]] == [f"message {number}"] * 2 and found[choice].stop == stop
    assert done(found[kernel.QUIT]) == taken and found[kernel.QUIT].stop == "thread function returned"
    assert done(found["object signaled"]) == [(wait, "SUCCESS", "forced"), ("NtTestAlert", "SUCCESS", "assumed"), (wait, *idle)]
    assert {e.target for t in (base, *branches) for e in t.events if e.name == wait} == {"1 objects"}


@pytest.mark.parametrize("sources, comes", [(0x08, True), (0x10, True), (0x80, True), (0x40, False), (0x07, False)])
def test_a_look_at_some_sources_only(sources, comes):
    """The upper half of the flags of PeekMessage.  Nobody sent this message, and no key or mouse made it."""
    code = PEEK_LOOP.replace("\n    peek 1 ", f"\n    peek {sources << 16 | 1:#x} ")
    (branch,) = [t for t in trace(code, branches=6)[1:] if (t.question.name, t.question.choice) == ("NtUserWaitMessage", "timer message arrives")]
    assert ("NtTestAlert" in [name for name, _ in calls(branch)]) == comes


def test_key_logger_loop():
    """Code that polls the keyboard does nothing until a key is down."""
    code = """
    sub rsp, 0x38
    mov r10d, 0x41
    mov eax, {NtUserGetAsyncKeyState}
    syscall
    test ax, ax
    jns done
    mov eax, {NtTestAlert}
    syscall
    done:
    add rsp, 0x38
    ret
    """
    base, branch = trace(code, branches=1)
    assert [n for n, _ in calls(base)] == ["NtUserGetAsyncKeyState"]
    assert branch.question.choice == kernel.KEY_PRESSED and calls(branch)[-1][0] == "NtTestAlert"


CONTINUE = """
    sub rsp, 0x38
    mov r10, context
    xor edx, edx
    mov eax, {NtContinue}
    syscall
    int3                         ; never reached
    align 16
    target:                      ; runs with the registers of the CONTEXT
    mov r10, rcx
    mov eax, {NtClose}
    syscall
    mov rcx, r12
    ret
    align 16
    context:
    times 0x30 db 0
    dd 0x10000B, 0x1F80
    times 0x44-0x38 db 0
    dd 0x202
    times 0x78-0x48 db 0
    dq 1, 0x1234, 3, 4, 0x100FC000, 6, 7, 8, 9, 10, 11, 12, 0x5678, 14, 15, 16, target
    times 0x2A0-0x100 db 0
"""


def test_continue_replaces_the_registers():
    def prepare(source):
        page = bytearray(source.data.get(0x100FC000, bytes(4096)))
        struct.pack_into("<Q", page, 0, engine.SENTINEL)
        source.data[0x100FC000] = bytes(page)

    (base,) = trace(CONTINUE, prepare=prepare)
    first, second = [e for e in base.events if e.kind == "syscall"]
    assert first.name == "NtContinue" and first.detail.startswith("with 0x1234")
    assert second.name == "NtClose" and second.target == "<handle 0x1234>"
    assert base.stop == "thread function returned"


def test_existing_memory_that_becomes_executable_is_saved():
    code = f"""
    sub rsp, 0x58
    mov qword [rsp+0x40], {CONTEXT:#x}
    mov qword [rsp+0x48], 0x1000
    mov byte [{CONTEXT:#x}], 0xC3
    mov r10, -1
    lea rdx, [rsp+0x40]
    lea r8, [rsp+0x48]
    mov r9d, 0x20
    lea rax, [rsp+0x50]
    mov [rsp+0x28], rax
    mov eax, {{NtProtectVirtualMemory}}
    syscall
    add rsp, 0x58
    ret
    """
    (base,) = trace(code)
    assert [(a.kind, a.target, a.data) for a in base.artifacts] == [("code", f"{CONTEXT:#x}", b"\xC3")]


# --- instructions that Unicorn does not know --------------------------------------------------

NUMBERED = "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15".split()  # as instructions number them


def run_bytes(code, low=False, limits=None):
    """Run machine code that starts with every register full.  Returns the run and the registers it changed."""
    source = FakeProcess(code)
    source.wow64 = low
    before = source.start() | {name: 0x1111_2222_3333_4444 + i for i, name in enumerate(NUMBERED) if name != "rsp"}
    run = engine.Engine(engine.Process(source), engine.State(before, last_unbacked=INJECTED, low=low), limits).run()
    return run, {name: run.reg(name) for name in [*NUMBERED, "eflags"] if run.reg(name) != before.get(name)}


@pytest.mark.parametrize("prefix, first, low", [
    ("f3", 0, False), ("f3 48", 0, False), ("f3 41", 8, False), ("f3 49", 8, False), ("f3 4e", 0, False), ("66 f3", 0, False),
    ("f3", 0, True), ("66 f3", 0, True),
])  # fmt: skip
def test_rdpid_gives_processor_0(prefix, first, low):
    for register in range(8):
        rdpid = bytes.fromhex(prefix) + bytes([0x0F, 0xC7, 0xF8 + register])
        run, changed = run_bytes(b"\xF9" + rdpid + b"\xCC\xF0", low)  # stc before it, and a breakpoint after it
        assert run.stop == f"exception: breakpoint (at {INJECTED + 2 + len(rdpid):#x})"
        assert changed == {NUMBERED[first + register]: 0, "eflags": 0x203}


@pytest.mark.parametrize("low", (False, True))
@pytest.mark.parametrize("code", ("0f0b", "f30fc739", "f30fc7f1", "f20fc7f9", "f0f30fc7f9", "f30fc7e9"))
def test_what_is_not_rdpid_ends_the_trace(code, low):
    """An undefined instruction, one with memory, others with the same first bytes, and rdpid with LOCK."""
    run, changed = run_bytes(b"\xF9" + bytes.fromhex(code) + b"\xCC", low)
    assert run.stop == f"Invalid instruction (UC_ERR_INSN_INVALID) (at {INJECTED + 1:#x})" and changed == {"eflags": 0x203}


def test_rdpid_at_the_end_of_the_memory():
    run, changed = run_bytes(b"\x90" * 0xFFC + bytes.fromhex("f30fc7f9"))
    assert run.stop == f"{INJECTED + 0x1000:#x} is not mapped (at {INJECTED + 0x1000:#x})" and changed == {"rcx": 0}


def test_rdpid_in_a_library_function():
    def prepare(source):
        page, offset = source.kernel32["Ticks"] & ~0xFFF, source.kernel32["Ticks"] & 0xFFF
        code = bytes.fromhex("f30fc7f8 83c005 c3")  # rdpid rax; add eax, 5; ret
        source.data[page] = source.data[page][:offset] + code + source.data[page][offset + len(code) :]

    (base,) = trace(f"sub rsp, 0x28\n{LIBRARY_CALL}\nadd rsp, 0x28\nret", prepare=prepare)
    assert base.stop == "thread function returned"
    assert [(e.name, e.result, e.basis) for e in base.events[:-1]] == [("kernel32.dll!Ticks", "0x5", "")]


def test_rdpid_over_and_over_comes_to_an_end():
    run, _ = run_bytes(bytes.fromhex("f30fc7f9 ebfa"), limits=engine.Limits(blocks=1000))
    assert run.stop == "instruction budget used up"


def test_all_instructions_name_the_same_processor():
    """rdpid, rdtscp, and cpuid 1 with its number of the interrupt controller."""
    for code, name, shift in (("f30fc7f9", "rcx", 0), ("0f01f9", "rcx", 0), ("b801000000 0fa2", "rbx", 24)):
        run, changed = run_bytes(bytes.fromhex(code) + b"\xCC")
        assert "breakpoint" in run.stop and changed[name] >> shift == 0


# The last ones do not mean anything to Capstone, but they do to the CPU
@pytest.mark.parametrize("prefix, low", [
    *((p, False) for p in ("", "48", "4f", "66", "f3", "f2", "2e", "65", "67", "f3 48", "66 66 66 48", "66 f3", "66 f2 26")),
    *((p, True) for p in ("", "66", "f3", "f2", "2e", "65", "67", "66 f3", "f2 67")),
])  # fmt: skip
@pytest.mark.parametrize("code, processor", [("0f31", {}), ("0f01f9", {"rcx": 0})], ids=["rdtsc", "rdtscp"])
def test_clock_with_useless_prefixes(code, processor, prefix, low):
    """The clock of the image, never that of the computer that Thaw runs on."""
    code = bytes.fromhex(prefix + code)
    run, changed = run_bytes(b"\xF9" + code + b"\xCC\xF0", low)  # stc before it, and a breakpoint after it
    assert run.stop == f"exception: breakpoint (at {INJECTED + 2 + len(code):#x})"
    ticks = (TIME * 300 + 20) & (1 << 64) - 1
    assert changed == {"rax": ticks & 0xFFFFFFFF, "rdx": ticks >> 32, "eflags": 0x203, **processor}


@pytest.mark.parametrize("low", (False, True))
@pytest.mark.parametrize("code", ("0f31", "0f01f9", "0fc7f0"))
def test_longest_instruction(code, low):
    """15 bytes.  With one more it is an exception."""
    code = bytes.fromhex(code)
    prefixes = b"\x66" * (15 - len(code))
    results = [run_bytes(prefixes + code + b"\xCC", low) for _ in range(2)]
    assert results[0][0].stop == f"exception: breakpoint (at {INJECTED + 16:#x})" and results[0][1] == results[1][1]
    run, changed = run_bytes(b"\x66" + prefixes + code + b"\xCC", low)
    assert "breakpoint" not in run.stop and not changed


@pytest.mark.parametrize("low", (False, True))
@pytest.mark.parametrize("code", ("f00f31", "66f00f31", "f0f20f31", "f00f01f9", "f3f00f01f9"))
def test_clock_with_lock_is_an_exception(code, low):
    run, changed = run_bytes(b"\xF9" + bytes.fromhex(code) + b"\xCC", low)
    assert run.stop == f"exception: invalid instruction (at {INJECTED + 1:#x})" and changed == {"eflags": 0x203}


@pytest.mark.parametrize("group", (0xF0, 0xF8), ids=["rdrand", "rdseed"])
@pytest.mark.parametrize("prefix, first, bits, low", [
    ("", 0, 32, False), ("41", 8, 32, False), ("48", 0, 64, False), ("49", 8, 64, False), ("66", 0, 16, False),
    ("66 41", 8, 16, False), ("66 48", 0, 64, False), ("2e", 0, 32, False), ("", 0, 32, True), ("66", 0, 16, True),
])  # fmt: skip
def test_random_numbers_are_made_up(prefix, first, bits, low, group):
    for register in range(8):
        code = bytes.fromhex(prefix) + bytes([0x0F, 0xC7, group + register])
        name = NUMBERED[first + register]
        before = run_bytes(b"\xCC")[0].reg(name)
        numbers = set()
        for _ in range(2):
            run, changed = run_bytes(b"\x68\xD7\x0E\0\0\x9D" + code + b"\xCC\xF0", low)  # push 0xed7; popf: all flags
            assert run.stop == f"exception: breakpoint (at {INJECTED + 7 + len(code):#x})"
            assert changed.keys() == {name, "eflags"}
            assert changed["eflags"] == 0x603  # of those that arithmetic changes, only carry is left
            numbers.add(changed[name])
        (number,), mask = numbers, (1 << bits) - 1
        assert number & ~mask == (before & ~mask if bits == 16 else 0) and number & mask not in (0, before & mask)


@pytest.mark.parametrize("low", (False, True))
@pytest.mark.parametrize("prefix", ("f0", "f2", "f3", "f3 66"))
def test_random_numbers_with_other_prefixes_end_the_trace(prefix, low):
    """As on a real CPU.  With F3, rdseed is rdpid."""
    run, changed = run_bytes(b"\xF9" + bytes.fromhex(prefix + "0fc7f1") + b"\xCC", low)
    assert run.stop == f"Invalid instruction (UC_ERR_INSN_INVALID) (at {INJECTED + 1:#x})" and changed == {"eflags": 0x203}


def test_every_random_number_is_another_one():
    code = """
    lea rdi, [rsp-0x800]
    mov ebx, 50
    again: rdrand rax
    rdrand rcx
    rdseed rdx
    mov [rdi], rax
    mov [rdi+8], rcx
    mov [rdi+16], rdx
    add rdi, 24
    dec ebx
    jnz again
    int3
    """
    run, _ = run_bytes(asm(code))
    assert "breakpoint" in run.stop
    assert len(set(struct.unpack("<150Q", run.read(run.reg("rdi") - 1200, 1200)))) == 150


def test_branch_draws_the_numbers_of_the_trace_it_comes_from():
    code = """
    sub rsp, 0x38
    rdrand rbx
    mov r10, -1
    mov edx, 7                   ; ProcessDebugPort
    lea r8, [rsp+0x28]
    mov r9d, 8
    mov qword [rsp+0x28], 0
    mov eax, {NtQueryInformationProcess}
    syscall
    rdrand rcx
    rdtsc
    int3
    """
    names = FakeProcess(b"\xC3")
    source = FakeProcess(asm(code.replace("{NtQueryInformationProcess}", str(names.numbers["NtQueryInformationProcess"]))))
    process, state = engine.Process(source), engine.State(source.start(), last_unbacked=INJECTED)
    first = engine.Engine(process, state).run()
    question = first.questions[0]
    second = engine.Engine(process, question.state).run(question.choice)
    first, second = ([run.reg(name) for name in ("rbx", "rcx", "rax", "rdx")] for run in (first, second))
    assert first == second and first[0] != first[1]


def test_bytes_inside_an_instruction_are_left_alone():
    """The bytes of rdtsc, rdtscp and rdrand in numbers, and a jump to the last two bytes of rdtscp."""
    run, changed = run_bytes(bytes.fromhex("b8 0f31480f b9 0f01f90f ba 0fc7f090 bb f3480f31 cc"))
    assert "breakpoint" in run.stop and changed == {"rax": 0x0F48310F, "rcx": 0x0FF9010F, "rdx": 0x90F0C70F, "rbx": 0x310F48F3}
    run, changed = run_bytes(bytes.fromhex("31c9 31ff ffc7 eb01 0f 01f9 cc"))  # add ecx, edi
    assert "breakpoint" in run.stop and changed == {"rcx": 1, "rdi": 1}


GOAL = INJECTED + 0x128  # where iretq goes


def iretq(rip=GOAL, cs=0x33, flags=0x246, rsp=CONTEXT + 0x7F3, ss=0x2B, now=0x202, wow64=False, code="iretq"):
    """Run ``iretq`` with these five values on the stack.  Returns how it ended, and all registers."""
    begin = asm(f"mov rsp, {INJECTED + 0x100:#x}\n{code}")
    values = struct.pack("<5Q", *(value & (1 << 64) - 1 for value in (rip, cs, flags, rsp, ss)))
    source = FakeProcess(begin.ljust(0x100, b"\x90") + values + b"\x90\xCC")
    source.wow64 = wow64
    before = source.start() | {name: 0x1111_2222_3333_4444 + i for i, name in enumerate(NUMBERED) if name != "rsp"}
    state = engine.State(before | {"eflags": now}, last_unbacked=INJECTED)
    run = engine.Engine(engine.Process(source), state, engine.Limits(blocks=1000)).run()
    return run.stop, {name: run.reg(name) for name in [*NUMBERED, "eflags"]}


@pytest.mark.parametrize("values, end, flags", [
    ({}, "exception: breakpoint (at 0x1f012a)", 0x246),
    ({"flags": 0}, "exception: breakpoint (at 0x1f012a)", 0x202),  # a program cannot turn interrupts off
    ({"flags": ~0x10100}, "exception: breakpoint (at 0x1f012a)", 0x244ED7),  # nor change its privileges
    ({"now": 0x40AD7, "flags": 0x202}, "exception: breakpoint (at 0x1f012a)", 0x202),
    ({"flags": 0x302}, "exception: single step (at 0x1f0129)", 0x302),
    ({"code": "push 0x302\npopfq\niretq"}, "exception: single step (at 0x1f0128)", 0x246),  # the old flag counts
    ({"cs": 0xBAD_0C00_1234_0033, "flags": 0xBAD_0C00_0000_0246, "ss": 0xBAD_0C00_1234_002B}, "exception: breakpoint (at 0x1f012a)", 0x246),
    ({"now": 0x4202}, "exception: general protection fault (at 0x1f0005)", 0x4202),
    *(({"cs": wrong}, "exception: general protection fault (at 0x1f0005)", 0x202) for wrong in (0, 0x30, 0x2B, 0x133)),
    *(({"ss": wrong}, "exception: general protection fault (at 0x1f0005)", 0x202) for wrong in (0, 0x28, 0x33, 0x12B)),
])  # fmt: skip
def test_iretq_does_what_the_processor_does(values, end, flags):
    """In a 32-bit program Unicorn runs the same instruction by itself, with the descriptors of Windows."""
    stop, registers = iretq(**values)
    assert (stop, registers) == iretq(**values, wow64=True)
    assert stop == end and registers["eflags"] == flags
    assert registers["rsp"] == (INJECTED + 0x100 if "protection" in end else CONTEXT + 0x7F3)


def test_iretq_does_not_leave_the_resume_flag():
    """It lasts for one instruction, and pushfq never shows it.  Unicorn keeps it, so this is not in the comparison."""
    assert iretq(flags=0x10246)[1]["eflags"] == 0x246


@pytest.mark.parametrize("values, reason", [
    *(({name: engine.poison(12 + i % 4)}, f"needs r{12 + i % 4}, which could not be recovered from the image")
      for i, name in enumerate(("rip", "cs", "flags", "rsp", "ss"))),
    ({"rip": 1 << 47}, "non-canonical or kernel address 0x800000000000"),
    ({"cs": 0x23}, "iretq to 32-bit code, which cannot be followed in a 64-bit program"),
    ({"code": f"mov rsp, {CONTEXT + 0xFE0:#x}\niretq"}, f"{CONTEXT + 0x1000:#x} is not mapped"),
])  # fmt: skip
def test_iretq_that_cannot_be_followed_says_why(values, reason):
    stop, registers = iretq(**values)
    assert stop.startswith(f"{reason} (at 0x1f00")
    assert registers["eflags"] == 0x202 and registers["rsp"] in (INJECTED + 0x100, CONTEXT + 0xFE0)


@pytest.mark.parametrize("load", ["mov ss, eax", "o16 mov ss, ax", "mov r9d, eax\nmov ss, r9d", "mov ds, eax", "mov es, eax", "or eax, 0x10000\nmov ss, eax"])
@pytest.mark.parametrize("wow64", [False, True])
def test_stack_selector_can_be_loaded_again(load, wow64):
    """Interrupts and single steps wait for the instruction after ``mov ss``, which some code uses against debuggers."""
    source = FakeProcess(asm(f"mov eax, ss\n{load}\nmov ebx, {load.split()[-2][:2]}\nint3"))
    source.wow64 = wow64
    run = engine.Engine(engine.Process(source), engine.State(source.start(), last_unbacked=INJECTED)).run()
    assert "breakpoint" in run.stop and run.reg("rbx") == 0x2B


@pytest.mark.parametrize("load", [
    "mov eax, 0x28\nmov ss, eax", "mov eax, 0x33\nmov ss, eax", "mov eax, 0x23\nmov es, eax", "mov eax, 0x53\nmov ds, eax",
    "push 0x2B\nmov ss, [rsp]", "push 0x2B\nmov ss, [rsp]\nvpxor xmm0, xmm0, xmm0",
])  # fmt: skip
def test_other_selectors_still_end_the_trace(load):
    source = FakeProcess(asm(load + "\nint3"))
    run = engine.Engine(engine.Process(source), engine.State(source.start(), last_unbacked=INJECTED)).run()
    assert "general protection fault" in run.stop


def test_iretq_over_and_over_comes_to_an_end():
    assert iretq(rip=INJECTED)[0] == "instruction budget used up"


def test_iretq_enters_32bit_code_of_a_32bit_program():
    """The same bytes, dec eax and nop, are one instruction in 64-bit code."""
    stop, registers = iretq(cs=0x23, wow64=True)
    assert stop == "exception: breakpoint (at 0x1f012a)" and registers["rsp"] == CONTEXT + 0x7F3


# The parts of RtlCaptureContext and RtlRestoreContext that matter here, in the page of PagedOut
CAPTURE_AND_RESTORE = """
    mov [rcx+0x90], rbx
    mov [rcx+0x38], cs
    mov [rcx+0x42], ss
    lea rax, [rsp+8]
    mov [rcx+0x98], rax
    mov rax, [rsp]
    mov [rcx+0xF8], rax
    mov dword [rcx+0x44], 0x246
    ret
    align 64
    sub rsp, 0x108
    mov ax, [rcx+0x42]
    mov [rsp+0x20], ax
    mov rax, [rcx+0x98]
    mov [rsp+0x18], rax
    mov eax, [rcx+0x44]
    mov [rsp+0x10], eax
    mov ax, [rcx+0x38]
    mov [rsp+8], ax
    mov rax, [rcx+0xF8]
    mov [rsp], rax
    mov rbx, [rcx+0x90]
    iretq
"""


def test_restored_registers_continue_where_they_were_saved():
    """As RtlRestoreContext does after an exception, and when the garbage collector of .NET lets a thread go on."""
    code = f"""
    push rbx
    sub rsp, 0x20
    mov ebx, 1234
    mov ecx, {CONTEXT:#x}
    mov rax, {{&PagedOut}}
    call rax                     ; returns twice
    mov ecx, ebx
    mov rax, {{&Sleep}}
    call rax
    xor byte [{CONTEXT + 0x800:#x}], 1
    jz done
    xor ebx, ebx
    mov ecx, {CONTEXT:#x}
    mov rax, {{&PagedOut}}+64
    call rax                     ; does not return
    int3
    done:
    add rsp, 0x20
    pop rbx
    ret
    """
    (base,) = trace(code, prepare=lambda source: source.place(source.kernel32["PagedOut"], asm(CAPTURE_AND_RESTORE)))
    assert base.stop == "thread function returned"
    assert [e.detail for e in base.events if e.kind == "syscall"] == ["1234 ms (skipped)"] * 2
    assert not [e for e in base.events if "cut short" in e.result]


# --- 32-bit programs --------------------------------------------------------------------------


def wow64(code32, low=True, prepare=None, only_process=False, inside=""):
    """A process that runs ``code32`` at INJECTED and has a wow64cpu.dll that makes system calls.

    As in Windows, 32-bit code jumps there, and the DLL switches to 64-bit mode and back.
    ``inside`` is what the DLL does before the system call, besides reading the arguments.
    """
    cpu, far = 0x77000000, 0x33
    table = FakeProcess(b"\xc3").numbers
    for name, number in table.items():
        code32 = code32.replace("{" + name + "}", str(number | 0x60000))  # with the bits that WoW64 adds
    gate = asm(f"""org {cpu + 0x1000:#x}
    bits 32
    jmp {far:#x}:inside
    bits 64
    inside:
    mov r12, rsp                 ; 32-bit stack: return address, then the arguments
    mov r10d, [r12+8]
    mov edx, [r12+12]
    mov r8d, [r12+16]
    mov r9d, [r12+20]
    {inside}
    syscall
    mov ecx, [r12]
    add r12, 4
    mov rsp, r12
    mov [back], ecx
    db 0x41, 0xFF, 0x2E          ; jmp far [r14], set by the caller
    align 16
    back: dd 0
    dw 0x23
    """.replace("syscall\n", "syscall\n    lea r14, [back]\n", 1))
    source = FakeProcess(asm(f"org {INJECTED:#x}\nbits 32\ngate equ {cpu + 0x1000:#x}\n" + code32))
    image = fakewin.make_pe("wow64cpu.dll", gate, {"Gate": 0x1000})
    source.wow64 = True
    source.modules.append(fakewin.Module(cpu, len(image), "wow64cpu.dll"))
    source.add_region(fakewin.Region(cpu, cpu + len(image), "PAGE_EXECUTE_WRITECOPY", False, "\\Windows\\System32\\wow64cpu.dll"), image)
    regs = source.start()
    page = bytearray(source.data[regs["rsp"] & ~0xFFF])
    struct.pack_into("<II", page, regs["rsp"] & 0xFFF, engine.SENTINEL32, 0x77)
    source.data[regs["rsp"] & ~0xFFF] = bytes(page)
    if prepare:
        prepare(source)
    if only_process:
        return engine.Process(source), regs, cpu + 0x1000 + gate.index(b"\x0f\x05") + 2
    return explore.explore(engine.Process(source), engine.State(regs, last_unbacked=INJECTED, low=low), 0)[0]


def test_32bit_code_makes_system_calls_and_returns():
    base = wow64("""
    push ebp
    mov ebp, esp
    push 0
    push 0
    push dword [ebp+8]           ; the thread argument, as a handle
    push 0                       ; return address of a stub that is not there
    mov eax, {NtClose}
    mov ecx, gate
    call ecx
    add esp, 16
    pop ebp
    ret 4
    """)
    (event,) = [e for e in base.events if e.kind == "syscall"]
    assert (event.name, event.origin, event.target) == ("NtClose", "direct", "<handle 0x77>")
    assert base.stop == "thread function returned"


def test_64bit_side_finds_its_teb_after_it_has_loaded_gs():
    """wow64cpu.dll loads all segment registers when it restores every register, and then reads the TEB."""
    inside = "mov ecx, 0x2B\nmov ds, ecx\nmov es, ecx\nmov gs, ecx\nmov r10, gs:[0x30]"
    base = wow64("push 0\npush 0\npush 0\nmov eax, {NtClose}\nmov ecx, gate\ncall ecx\nadd esp, 12\nret 4", inside=inside)
    (event,) = [e for e in base.events if e.kind == "syscall"]
    assert (event.target, base.stop) == (f"<handle {fakewin.TEB:#x}>", "thread function returned")
    for value, end in ((0x53, "exception: general protection fault"), (0, "0x30 is not mapped")):  # what follows on a real CPU is not known
        base = wow64("push 0\nmov ecx, gate\ncall ecx", inside=f"mov ecx, {value}\nmov gs, ecx\nmov r10, gs:[0x30]")
        assert base.stop.startswith(end) and not [e for e in base.events if e.kind == "syscall"]


@pytest.mark.parametrize("start", [0x701000, 0x700FF8])  # the second one begins in a page that is loaded later than the code
@pytest.mark.parametrize("avx", [False, True])
@pytest.mark.parametrize("low", [False, True])
def test_code_that_thaw_overwrites_does_not_run_again(low, avx, start):
    """Unicorn notices what the code writes, but not what the answer to a system call or an AVX instruction writes."""
    def prepare(source):
        for base, number in ((0x700000, 0x111), (0x710000, 0x222)):
            code = bytes(0x1000) + asm(f"mov eax, {number}\nret")
            source.add_region(Region(base, base + 0x2000, "PAGE_EXECUTE_READWRITE"), code.ljust(0x2000, b"\0"))

    gate = "\nmov ecx, gate\ncall ecx\nadd esp, 20\n"
    if avx:
        write = f"mov edx, {start}\nvmovdqu xmm0, [rdx+0x10000]\nvmovdqu [rdx], xmm0\n".replace("rdx", "edx" if low else "rdx")
    elif low:
        write = f"push 16\npush {start + 0x10000}\npush {start}\npush -1\npush 0\nmov eax, {{NtWriteVirtualMemory}}" + gate
    else:
        write = f"mov r10, -1\nmov edx, {start}\nlea r8, [rdx+0x10000]\nmov r9d, 16\nmov qword [rsp+0x28], 0\nmov eax, {{NtWriteVirtualMemory}}\nsyscall\n"
    run = "mov ebx, 0x701000\nmov al, [rbx]\ncall rbx\n"  # read it first: a block whose page is loaded by running it is another case
    code = (run + write + run).replace("rbx", "ebx" if low else "rbx")
    if low:
        inside = "movsxd r10, r10d\nsub rsp, 0x40\nmov qword [rsp+0x28], 0"  # as wow64.dll does it
        base = wow64("push ebx\n" + code + "push 0\npush 0\npush 0\npush eax\npush 0\nmov eax, {NtClose}" + gate + "pop ebx\nret 4", prepare=prepare, inside=inside)
    else:
        (base,) = trace("push rbx\nsub rsp, 0x40\n" + code + "mov r10, rax\nmov eax, {NtClose}\nsyscall\nadd rsp, 0x40\npop rbx\nret", prepare=prepare)
    assert [e.target for e in base.events if e.name == "NtClose"] == ["<handle 0x222>"] and base.stop == "thread function returned"


@pytest.mark.parametrize("first, code, store", [
    ("0x111", "mov eax, 0x111\nret", "mov [rdx], rax"),
    ("0x111", "mov eax, 0x111\nret", "vmovq xmm0, rax\nvmovq [rdx], xmm0"),
    ("0x222", "mov dword [rel place+1], 0x222\nplace:\nmov eax, 0x111\nret", ""),  # changes the block that is running
])  # fmt: skip
def test_code_can_change_if_running_it_has_loaded_its_page(first, code, store):
    """Unicorn keeps such a block, but does not know which page it came from."""
    (base,) = trace(
        "push rbx\npush rsi\nsub rsp, 0x28\nmov ebx, 0x700000\ncall rbx\nmov esi, eax\nmov edx, ebx\nmov rax, 0xC300000222B8\n"  # mov eax, 0x222; ret
        + store + "\ncall rbx\nmov ebx, eax\nmov r10, rsi\nmov eax, {NtClose}\nsyscall\nmov r10, rbx\nmov eax, {NtClose}\nsyscall\nadd rsp, 0x28\npop rsi\npop rbx\nret",
        prepare=lambda source: source.add_region(Region(0x700000, 0x701000, "PAGE_EXECUTE_READWRITE"), asm(code).ljust(0x1000, b"\0")),
    )  # fmt: skip
    assert [e.target for e in base.events if e.name == "NtClose"] == [f"<handle {first}>", "<handle 0x222>"]


@pytest.mark.parametrize("bits", (64, 32))
def test_a_fault_is_at_its_instruction_if_running_the_code_has_loaded_its_page(bits):
    """Unicorn drops such a block at the first memory that it has to get, and then only knows where the block began."""
    code = asm(f"bits {bits}\nmov ecx, {CONTEXT:#x}\nmov eax, [ecx]\nmov ecx, 0x900000\nmov eax, [ecx]\nret")
    prepare = lambda source: source.add_region(Region(0x700000, 0x701000, "PAGE_EXECUTE_READ"), code)  # noqa: E731
    base = trace("mov eax, 0x700000\njmp rax", prepare=prepare)[0] if bits == 64 else wow64("mov eax, 0x700000\njmp eax", prepare=prepare)
    place = 0x700000 + code.rindex(b"\xb9") + 5  # behind the second "mov ecx"
    assert base.stop == f"0x900000 is not mapped (at {place:#x})"


def test_32bit_code_reads_the_gs_that_it_has_loaded():
    base = wow64("mov eax, 0x2B\nmov gs, ax\nxor ebx, ebx\nmov bx, gs\npush 0\npush 0\npush ebx\npush 0\nmov eax, {NtClose}\nmov ecx, gate\ncall ecx\nadd esp, 16\nret 4")
    assert [e.target for e in base.events if e.kind == "syscall"] == ["<handle 0x2b>"]


def test_32bit_cut_short_lookup_of_an_address():
    base = wow64(f"""
    push host
    mov eax, {WS2_32 + 0x1000:#x}
    call eax
    mov eax, [eax+12]            ; list of addresses
    mov eax, [eax]
    push dword [eax]
    push 0
    mov eax, {{NtClose}}
    mov ecx, gate
    call ecx
    add esp, 8
    ret 4
    host: db "10.1.2.3", 0
    """, prepare=add_ws2_32)  # fmt: skip
    assert "address taken from the argument" in base.events[0].result and base.events[0].basis == "assumed"
    (event,) = [e for e in base.events if e.kind == "syscall"]
    assert event.target == "<handle 0x302010a>" and base.stop == "thread function returned"


def test_32bit_vector_and_segment_instructions():
    """The upper registers do not exist, fs points to the 32-bit TEB, addresses wrap at 4 GB."""

    def prepare(source):
        page = bytearray(4096)
        page[0:32] = bytes(range(32))
        source.data[CONTEXT] = bytes(page)

    base = wow64(f"""
    mov esi, {CONTEXT:#x}
    vmovdqu ymm0, [esi]
    vmovdqu [esi+0x40], ymm0
    vzeroupper
    push dword [esi+0x44]
    push 0
    mov eax, {{NtClose}}
    mov ecx, gate
    call ecx
    add esp, 8
    ret 4
    """, prepare=prepare)  # fmt: skip
    (event,) = [e for e in base.events if e.kind == "syscall"]
    assert event.target == "<handle 0x7060504>" and base.stop == "thread function returned"


def test_frozen_thread_runs_until_its_32bit_code_continues():
    """Other 32-bit code can then take over, with the 64-bit side in working order."""
    process, regs, after_call = wow64("nop\nnop\nret 4", only_process=True)
    stack = regs["rsp"] - 0x100
    page = bytearray(process.source.data[stack & ~0xFFF])
    struct.pack_into("<I", page, stack & 0xFFF, INJECTED + 1)  # where the system call returns to
    process.source.data[stack & ~0xFFF] = bytes(page)
    regs.update(rip=after_call, r12=stack, rax=0)
    run = engine.Engine(process, engine.State(regs), explore=False)
    assert run.run_to_low()
    assert run.reg("rip") == INJECTED + 1 and run.reg("rsp") == stack + 4 and run.reg("r14") > 0x77000000
    never = engine.Engine(process, engine.State({**regs, "rip": 0x1234}), explore=False)
    assert not never.run_to_low()


OWN_STACK = """
    mov r13, [gs:abs 0x1488]     ; TlsSlots[1]
    lea ecx, [r12+4]
    mov [r13+4+0xC4], ecx        ; Esp of the 32-bit context
    lea rsp, [r13+0x700]
"""


@pytest.mark.parametrize("below, calls_of_loop", [(0x20, 7), (0, 4)], ids=["two depths", "one depth"])
def test_32bit_calls_from_another_depth_of_the_stack_are_no_loop(below, calls_of_loop):
    """The 64-bit side makes them all from one place, with a stack of its own that is the same each time."""

    def prepare(source):
        page = struct.pack("<Q", fakewin.TEB + 0x1800).rjust(0x490, b"\0")
        source.add_region(fakewin.Region(fakewin.TEB + 0x1000, fakewin.TEB + 0x2000, "PAGE_READWRITE"), page)

    code = f"""
    push ebx
    xor ebx, ebx
    next:
    call ask
    sub esp, {below}
    call ask
    add esp, {below}
    inc ebx
    cmp ebx, LAST
    jne next
    pop ebx
    ret 4
    ask:
    times 4 push 0
    push 0                       ; return address of a stub that is not there
    mov eax, {{NtTestAlert}}
    mov ecx, gate
    call ecx
    add esp, 20
    ret
    """
    base = wow64(code.replace("LAST", "3" if below else "1"), prepare=prepare, inside=OWN_STACK)
    assert base.stop == "thread function returned" and len(calls(base)) == (6 if below else 2)
    loop = wow64(code.replace("LAST", "0"), prepare=prepare, inside=OWN_STACK)
    assert loop.stop == "loop: same call 4 times" and len(calls(loop)) == calls_of_loop


def test_what_a_64bit_program_keeps_there_does_not_hide_a_loop():
    def prepare(source):
        page = struct.pack("<Q", fakewin.TEB + 0x1800).rjust(0x490, b"\0")  # its own TlsSlots[1]
        source.add_region(fakewin.Region(fakewin.TEB + 0x1000, fakewin.TEB + 0x2000, "PAGE_READWRITE"), page)

    (base,) = trace(f"""
    again: inc dword [abs {fakewin.TEB + 0x1800 + 4 + 0xC4:#x}]
    mov r10, -1
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov eax, {{NtTestAlert}}
    syscall
    jmp again
    """, prepare=prepare)
    assert base.stop == "loop: same call 4 times" and len(calls(base)) == 4


def test_memory_for_32bit_programs_is_low():
    source = FakeProcess(b"\xc3")
    source.wow64 = True
    process = engine.Process(source)
    assert 0x1000_0000 <= process.low_memory < 0x7FFE_0000 and not source.region_at(process.low_memory)


def test_protection_of_pages_that_left_the_working_set():
    """A present page has the NX bit; one in transition has the protection code of Windows instead."""
    from thawcore.source import executable

    assert executable(0x1234_5067) and not executable(0x1234_5067 | 1 << 63)
    transition = lambda protection: 0x1234_5000 | 1 << 11 | protection << 5  # noqa: E731
    assert [p for p in range(8) if executable(transition(p))] == [2, 3, 6, 7]


def test_where_the_common_copy_of_a_page_is():
    mask = 1 << 45
    table = 0xC204_1F0A_0000  # bit 29 is clear, so the stored address is inverted there
    region = Region(0x10000, 0x14000, "PAGE_EXECUTE_WRITECOPY", False, "a.dll", (table, table + 16))
    third = 0x12000
    assert prototype(0, region, third, mask) == table + 16
    assert prototype(0xFFFFFFFF0000 << 16 | 0x490, region, third, mask) == table + 16
    assert prototype(0, region, 0x13000, mask) == 0  # past the last entry
    assert prototype(0, Region(0x10000, 0x14000), third, mask) == 0  # no table
    assert prototype((table + 0x100 << 16 | 0x400) ^ mask, region, third, mask) == table + 0x100
    merged = table + 0x100 | 1 << 29
    assert prototype(merged << 16 | 0xC10, region, third, mask) == merged
    assert prototype(table + 0x100 << 16 | 0x400, region, third, 0) == table + 0x100
    assert prototype(5 << 32 | 0x84, region, third, mask) == 0  # in the page file
    assert prototype(1, region, third, mask) == 0  # points outside of the image

    assert frame(0x8000_0000_1234_5867, mask) == 0x1234_5000
    assert frame(0x1234_5860 ^ mask, mask) == 0x1234_5000
    assert frame(0x1234_5870, mask) == 0x1234_5000
    assert frame(0x1234_5860, 0) == 0x1234_5000
    assert frame(0xC204_1F0A_0000_0460, mask) == 0
    assert frame(5 << 32 | 0x84, mask) == 0
    assert frame(0, mask) == 0
