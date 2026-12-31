"""Library functions that are answered as a whole, also for a thread that is in one of them."""
import ctypes
import random
import struct
from ctypes import c_uint16 as u16, c_uint32 as u32, c_uint64 as u64

import fakewin
import pytest
import test_plugin
import winimage
from fakewin import CONTEXT, INJECTED, STACK, TEB, FakeProcess, asm
from test_plugin import TABLES
from thawcore import engine, explore, kernel, lookup, retrace

WS2_32, DNSAPI, KERNEL32, KERNELBASE, USER32, ADVAPI32 = 0x71000000, 0x72000000, 0x73000000, 0x74000000, 0x75000000, 0x76000000  # low enough for 32-bit programs as well
TEB32 = CONTEXT + 0xE00
NAME, SERVICE, HINTS, RESULT = CONTEXT, CONTEXT + 0x200, CONTEXT + 0x300, CONTEXT + 0x400
REAL = 0x77  # what the functions return when their own code runs
LOOKUPS = [name for name, (kind, _) in lookup.FUNCTIONS.items() if kind in (lookup.INFO, lookup.ENTRY, lookup.QUERY)]
DEBUG = [name for name, (kind, _) in lookup.FUNCTIONS.items() if kind == lookup.DEBUG]
COUNTS = {"ws2_32.dll!getaddrinfo": 4, "ws2_32.dll!GetAddrInfoW": 4, "ws2_32.dll!gethostbyname": 1, "ws2_32.dll!freeaddrinfo": 1,
          "ws2_32.dll!FreeAddrInfoW": 1, "dnsapi.dll!DnsQuery_A": 6, "dnsapi.dll!DnsQuery_UTF8": 6, "dnsapi.dll!DnsQuery_W": 6,
          "dnsapi.dll!DnsFree": 2, "dnsapi.dll!DnsRecordListFree": 2, "advapi32.dll!GetUserNameA": 2, "advapi32.dll!GetUserNameW": 2,
          **{f"{module}.dll!OutputDebugString{kind}": 1 for module in ("kernel32", "kernelbase") for kind in "AW"},
          "user32.dll!GetClipboardData": 1, "user32.dll!SetClipboardData": 2, "kernel32.dll!GlobalSize": 1, "kernelbase.dll!GlobalSize": 1}  # fmt: skip
GONE = {8: "sub rsp, 0x28\nxor ecx, ecx\nxor edx, edx\nmov eax, {0}\ncall rax\nadd rsp, 0x28\nret", 4: "bits 32\nmov eax, {0}\ncall eax\nret {1}"}


def structure(name, *fields):
    return type(name, (ctypes.LittleEndianStructure,), {"_fields_": list(fields)})


def structures(pointer):
    """From the headers of Windows: ws2def.h, winsock.h, windnsdef.h."""
    return {
        lookup.INFO: structure("addrinfo", ("ai_flags", u32), ("ai_family", u32), ("ai_socktype", u32), ("ai_protocol", u32),
                               ("ai_addrlen", pointer), ("ai_canonname", pointer), ("ai_addr", pointer), ("ai_next", pointer)),
        lookup.ENTRY: structure("hostent", ("h_name", pointer), ("h_aliases", pointer), ("h_addrtype", u16), ("h_length", u16),
                                ("h_addr_list", pointer)),
        lookup.QUERY: structure("DNS_RECORD", ("pNext", pointer), ("pName", pointer), ("wType", u16), ("wDataLength", u16),
                                ("Flags", u32), ("dwTtl", u32), ("dwReserved", u32), ("IpAddress", ctypes.c_ubyte * 4)),
    }  # fmt: skip


class Program:
    """Code that calls one function: "call rax", and a breakpoint after it."""

    def __init__(self, width=8, gone=False):
        self.width, self.source = width, FakeProcess(b"\xff\xd0\xcc")
        self.source.wow64 = width == 4
        for base, module in ((WS2_32, "ws2_32.dll"), (DNSAPI, "dnsapi.dll"), (KERNEL32, "kernel32.dll"), (KERNELBASE, "kernelbase.dll"),
                             (USER32, "user32.dll"), (ADVAPI32, "advapi32.dll")):  # fmt: skip
            code, exports = b"", {}
            for name, count in COUNTS.items():
                if name.startswith(module):
                    exports[name.partition("!")[2]] = 0x1000 + len(code)
                    leave = b"\xc3" if width == 8 else struct.pack("<BH", 0xC2, 4 * count)
                    body = asm(GONE[width].format(base + 0x2000, 4 * count)) if gone else struct.pack("<BI", 0xB8, REAL) + leave
                    code += body.ljust(64, b"\xcc")
            image = fakewin.make_pe(module, code.ljust(0x2000, b"\xcc"), exports)
            self.source.modules.append(fakewin.Module(base, len(image), module))
            self.source.add_region(fakewin.Region(base, base + len(image), "PAGE_EXECUTE_WRITECOPY", False, "\\Windows\\System32\\" + module), image)
            del self.source.data[base + 0x2000]
        self.process = engine.Process(self.source)

    def address(self, name):
        return next(address for address, known in self.process.lookups.items() if known == name)

    def put(self, address, data):
        page = bytearray(self.source.data[address & ~0xFFF])
        page[address & 0xFFF : (address & 0xFFF) + len(data)] = data
        self.source.data[address & ~0xFFF] = bytes(page)
        self.source._pages.clear()

    def state(self, name, *args, world=None):
        args = [*args, *[0xBAD0 + i for i in range(6 - len(args))]]
        rsp = STACK + 0x8000
        if self.width == 8:
            stack = struct.pack("<4Q2Q", *[0xBAD] * 4, *args[4:])
            regs = dict(zip(("rcx", "rdx", "r8", "r9"), args))
        else:
            stack, regs = struct.pack("<6I", *args), {"fs_base": TEB32}
        self.source.data[rsp] = stack.ljust(0x1000, b"\0")
        self.source._pages.clear()
        regs.update(rip=INJECTED, rsp=rsp, rax=self.address(name), eflags=0x202, gs_base=TEB, mxcsr=0x1F80)
        return engine.State(regs, world=world or kernel.World(), last_unbacked=INJECTED, low=self.width == 4)

    def call(self, name, *args, world=None):
        run = engine.Engine(self.process, self.state(name, *args, world=world)).run()
        assert "breakpoint" in run.stop
        assert run.reg("rsp") == STACK + 0x8000 + (4 * COUNTS[name] if self.width == 4 else 0)
        return run

    def pointer(self, run, address):
        return int.from_bytes(run.read(address, self.width), "little")


def encoded(name, text):
    return (text + "\0").encode("utf-16-le" if name.endswith("W") else "ascii")


def ask(program, name, host="www.example.com", service="", hints=(0, 0, 0, 0), kind=1, world=None):
    """Call a lookup function the usual way."""
    program.put(CONTEXT, bytes(0xE00))
    program.put(NAME, encoded(name, host))
    program.put(SERVICE, encoded(name, service))
    program.put(HINTS, struct.pack("<4I", *hints))
    program.put(RESULT, b"\xaa" * 8)
    info = (NAME, SERVICE if service else 0, HINTS if any(hints) else 0, RESULT)
    args = {lookup.INFO: info, lookup.ENTRY: (NAME,), lookup.QUERY: (NAME, kind | 0xBAD0000, 0, 0, RESULT, 0)}
    return program.call(name, *args[lookup.FUNCTIONS[name][0]], world=world)


def other_answer(program, run):
    (question,) = run.questions
    return engine.Engine(program.process, question.state).run(question.choice)


def last_error(program, run):
    return struct.unpack("<I", run.read(TEB + 0x68 if program.width == 8 else TEB32 + 0x34, 4))[0]


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("name", LOOKUPS)
def test_nobody_has_the_name(name, width):
    program, kind = Program(width), lookup.FUNCTIONS[name][0]
    run = ask(program, name)
    status = {lookup.INFO: 11001, lookup.ENTRY: 0, lookup.QUERY: 9003}[kind]
    assert run.reg("rax") == status
    event = run.events[0]
    assert (event.kind, event.name, event.caller, event.target) == ("api", name, hex(INJECTED + 2), "www.example.com")
    assert (event.result, event.basis) == (f"{status:#x} (cut short: host not found)", "assumed")
    assert event.detail.startswith(("L" if name.endswith("W") else "") + "'www.example.com'") and event.detail.count(",") == COUNTS[name] - 1
    assert kind == lookup.ENTRY or program.pointer(run, RESULT) == 0
    assert last_error(program, run) == (0 if kind == lookup.QUERY else 11001)
    assert [(q.choice, q.name, q.target, q.caller, q.index) for q in run.questions] == [(lookup.FOUND, name, "www.example.com", hex(INJECTED + 2), 0)]


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("name", LOOKUPS)
def test_the_name_has_an_address(name, width):
    program, kind = Program(width), lookup.FUNCTIONS[name][0]
    run = other_answer(program, ask(program, name, service="8443", hints=(2, 2, 1, 6)))
    event = run.events[0]
    base = run.reg("rax") if kind == lookup.ENTRY else program.pointer(run, RESULT)
    assert run.reg("rax") == (base if kind == lookup.ENTRY else 0) and last_error(program, run) == 0 and not run.questions
    assert (event.basis, event.target) == ("forced", "www.example.com") and "made-up address 192.0.2.1)" in event.result
    layout = structures(u64 if width == 8 else u32)[kind]
    found = layout.from_buffer_copy(run.read(base, ctypes.sizeof(layout)))
    text = {lookup.INFO: "ai_canonname", lookup.ENTRY: "h_name", lookup.QUERY: "pName"}[kind]
    assert run.read(getattr(found, text), 40).startswith(encoded(name, "www.example.com"))
    if kind == lookup.INFO:
        assert (found.ai_flags, found.ai_family, found.ai_socktype, found.ai_protocol, found.ai_addrlen, found.ai_next) == (0, 2, 1, 6, 16, 0)
        assert run.read(found.ai_addr, 16) == b"\2\0\x20\xfb\xc0\0\2\1" + bytes(8)
    elif kind == lookup.ENTRY:
        assert (found.h_addrtype, found.h_length, program.pointer(run, found.h_aliases)) == (2, 4, 0)
        assert run.read(program.pointer(run, found.h_addr_list), 4) == b"\xc0\0\2\1"
        assert program.pointer(run, found.h_addr_list + width) == 0
    else:
        assert (found.pNext, found.wType, found.wDataLength, found.Flags & 3, bytes(found.IpAddress)) == (0, 1, 4, 1, b"\xc0\0\2\1")


def test_two_names_of_one_function(monkeypatch):
    source = Program().source
    monkeypatch.setattr(lookup.pe, "exports", lambda *_: {"freeaddrinfo": 0x10, "FreeAddrInfoW": 0x10})
    assert lookup.functions(source) == {0x10: "ws2_32.dll!freeaddrinfo"}


def test_long_name():
    host = "a" * 200 + ".example"
    assert ask(Program(), INFO_CALL, host).events[0].target == host


def test_no_questions_in_a_run_that_does_not_explore():
    program = Program()
    program.put(NAME, b"www.example.com\0")
    run = engine.Engine(program.process, program.state(INFO_CALL, NAME, 0, 0, RESULT), explore=False).run()
    assert "host not found" in run.events[0].result and not run.questions


def test_a_branch_remembers_its_hosts():
    program = Program()
    world = other_answer(program, ask(program, "ws2_32.dll!getaddrinfo", "one.example")).world
    again = ask(program, "ws2_32.dll!gethostbyname", "ONE.example.", world=world)
    assert "192.0.2.1)" in again.events[0].result and again.events[0].basis == "forced" and not again.questions
    second = ask(program, "ws2_32.dll!getaddrinfo", "two.example", world=world)
    assert "host not found" in second.events[0].result and second.events[0].basis == "assumed"
    assert "192.0.2.2)" in other_answer(program, second).events[0].result
    assert not program.process.source.wow64 and world.hosts == {"one.example": "192.0.2.1"}  # no trace changes another one


def test_canonical_name_only_on_request():
    program = Program()
    run = other_answer(program, ask(program, "ws2_32.dll!getaddrinfo"))
    found = structures(u64)[lookup.INFO].from_buffer_copy(run.read(program.pointer(run, RESULT), 48))
    assert (found.ai_canonname, found.ai_socktype, found.ai_protocol, run.read(found.ai_addr + 2, 2)) == (0, 0, 0, b"\0\0")


INFO_CALL, DNS_CALL = "ws2_32.dll!getaddrinfo", "dnsapi.dll!DnsQuery_A"


@pytest.mark.parametrize("host", ("192.0.2.7", "1.2.3", "10.1", "0x7f.1", "::1", "fe80::1.2.3.4", "localhost", "localhost.", "DESKTOP-1", "192.0.2.7.", "1.0x7f", "www.example.com:80", "", "a" * 300 + ".example", "caf\xe9.example", "a\n.example"))
@pytest.mark.parametrize("name", LOOKUPS)
def test_names_that_need_no_server(name, host):
    """Numbers, names of this computer and text that is no name are the business of the real code."""
    program = Program()
    program.put(NAME, (host + "\0").encode("utf-16-le" if name.endswith("W") else "latin-1"))
    program.put(RESULT, bytes(8))
    args = {lookup.INFO: (NAME, 0, 0, RESULT), lookup.ENTRY: (NAME,), lookup.QUERY: (NAME, 1, 0, 0, RESULT, 0)}
    run = program.call(name, *args[lookup.FUNCTIONS[name][0]])
    assert run.reg("rax") == REAL and run.events[0].result == hex(REAL) and not run.questions


NOWHERE = 0x123456000


@pytest.mark.parametrize("name, args", (
    (INFO_CALL, (0, 0, 0, RESULT)), (INFO_CALL, (8, 0, 0, RESULT)), (INFO_CALL, (NOWHERE, 0, 0, RESULT)), (INFO_CALL, (1 << 63, 0, 0, RESULT)),
    (INFO_CALL, (NAME, 0, NOWHERE, RESULT)), (INFO_CALL, (NAME, 0, 0, 0)), (INFO_CALL, (NAME, 0, 0, NOWHERE)),
    (INFO_CALL, (NAME, 0, HINTS, RESULT)), (INFO_CALL, (NAME, 0, HINTS + 16, RESULT)), (INFO_CALL, (CONTEXT + 0xFFC, 0, 0, RESULT)),
    ("ws2_32.dll!GetAddrInfoW", (CONTEXT + 0xFFD, 0, 0, RESULT)), ("ws2_32.dll!gethostbyname", (0,)), (DNS_CALL, (0, 1, 0, 0, RESULT, 0)),
))  # fmt: skip
def test_strange_arguments(name, args):
    program = Program()
    program.put(NAME, b"www.example.com\0")
    program.put(HINTS, struct.pack("<8I", 4, 0, 0, 0, 0, 17, 0, 0))  # AI_NUMERICHOST; a family that is none
    program.put(CONTEXT + 0xFFC, b"a.bc")  # goes on where no memory is
    run = program.call(name, *args)
    assert run.reg("rax") == REAL and not run.questions


@pytest.mark.parametrize("name, options", (
    (INFO_CALL, {"hints": (0, 23, 0, 0)}), (INFO_CALL, {"service": "https"}), (INFO_CALL, {"service": "65536"}),
    (DNS_CALL, {"kind": 16}), (DNS_CALL, {"kind": 28}),
))  # fmt: skip
def test_questions_without_an_answer(name, options):
    """IPv6, the names of services and records other than A: nobody has the name, and there is nothing to make up."""
    program = Program()
    world = kernel.World(hosts={"www.example.com": "192.0.2.1"})
    for run in (ask(program, name, **options), ask(program, name, **options, world=world)):
        assert "host not found" in run.events[0].result and not run.questions and program.pointer(run, RESULT) == 0


def test_a_query_that_wants_no_records():
    program = Program()
    program.put(NAME, b"www.example.com\0")
    run = program.call(DNS_CALL, NAME, 1, 0, 0, 0, 0)
    assert run.reg("rax") == 9003 and not run.questions


@pytest.mark.parametrize("name, lookup_name", (
    ("ws2_32.dll!freeaddrinfo", INFO_CALL), ("ws2_32.dll!FreeAddrInfoW", "ws2_32.dll!GetAddrInfoW"),
    ("dnsapi.dll!DnsRecordListFree", DNS_CALL), ("dnsapi.dll!DnsFree", DNS_CALL),
))  # fmt: skip
@pytest.mark.parametrize("width", (8, 4))
def test_made_up_memory_is_not_given_to_the_heap(name, lookup_name, width):
    program = Program(width)
    done = other_answer(program, ask(program, lookup_name))
    run = program.call(name, program.pointer(done, RESULT), 1, world=done.world)
    assert run.reg("rax") == 0 and run.events[0].result == "0x0 (cut short: the memory was made up)" and not run.questions
    assert program.call(name, CONTEXT, 1, world=done.world).reg("rax") == REAL
    program.put(CONTEXT, encoded(name, "www.example.com"))
    call = kernel.Call(name, engine.Engine(program.process, program.state(name)), [CONTEXT, 1], None)
    assert lookup.host(call) == ""  # whatever is there


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("name", LOOKUPS)
def test_cut_short_with_a_known_result(name, width):
    """The code of the function runs into a missing page.  0 with an empty result would claim success."""
    program, kind = Program(width, gone=True), lookup.FUNCTIONS[name][0]
    run = ask(program, name, "198.51.100.9", service="80")
    base = run.reg("rax") if kind == lookup.ENTRY else program.pointer(run, RESULT)
    assert b"\xc6\x33\x64\x09" in run.read(base, 0x80) and (kind == lookup.ENTRY or run.reg("rax") == 0)
    event = run.events[0]
    assert event.result.endswith("is paged out; address taken from the argument)") and event.basis == "assumed"
    run = ask(program, name, "printer")
    status = {lookup.INFO: 11001, lookup.ENTRY: 0, lookup.QUERY: 9003}[kind]
    assert run.reg("rax") == status and run.events[0].result.endswith("is paged out; host not found)")
    assert kind == lookup.ENTRY or program.pointer(run, RESULT) == 0


def test_a_real_result_whose_release_is_cut_short():
    program = Program(gone=True)
    event = program.call("ws2_32.dll!freeaddrinfo", HINTS).events[0]
    assert event.result.endswith("is paged out)") and event.basis == "assumed"


@pytest.mark.parametrize("gone", (False, True))
def test_stack_ends_behind_the_arguments(gone):
    program = Program(gone=gone)
    program.put(NAME, b"www.example.com\0")
    state = program.state("ws2_32.dll!gethostbyname", NAME)
    state.regs["rsp"] = STACK + fakewin.STACK_SIZE - 8
    run = engine.Engine(program.process, state).run()
    assert "breakpoint" in run.stop and "host not found" in run.events[0].result


def test_first_page_of_the_function_is_missing():
    program = Program()
    del program.source.data[WS2_32 + 0x1000]
    run = ask(program, INFO_CALL)
    assert run.events[0].result == "0x2af9 (cut short: host not found)" and len(run.questions) == 1


def test_a_dll_calls_the_function():
    """Nothing in unbacked memory is involved, but the answer is needed just the same."""
    program = Program()
    program.source.modules.append(fakewin.Module(INJECTED, 0x1000, "app.exe"))
    run = ask(program, INFO_CALL)
    assert run.events[0].caller == "app.exe+0x2" and "host not found" in run.events[0].result


CONNECT = """
    sub rsp, 0x88
    lea r12, [hosts]
    next:
    mov rcx, r12
    lea rdx, [port]
    xor r8d, r8d
    lea r9, [rsp+0x40]
    mov eax, {getaddrinfo}
    call rax
    test eax, eax
    jnz missing
    mov rcx, [rsp+0x40]
    mov rax, [rcx+0x20]          ; ai_addr
    movups xmm0, [rax]
    movups [rsp+0x68], xmm0      ; the end of what connect sends to the driver
    mov eax, {freeaddrinfo}
    call rax
    mov r10d, 0x1234             ; a socket
    mov eax, 0x12007
    mov [rsp+0x30], rax
    lea rax, [rsp+0x50]
    mov [rsp+0x38], rax
    mov qword [rsp+0x40], 0x28
    lea rax, [rsp+0x48]
    mov [rsp+0x28], rax
    mov eax, {NtDeviceIoControlFile}
    syscall
    missing:
    add r12, 16
    cmp byte [r12], 0
    jne next
    add rsp, 0x88
    ret
    port: db "5183", 0
    align 16
    hosts:
"""


def loader(*hosts, known=()):
    """Tries its servers one after the other, like the malware this was made for.  Returns the traces."""
    program = Program()
    code = CONNECT + "\n".join(f"db '{host}', 0\nalign 16, db 0" for host in hosts) + "\ndb 0"
    for name in ("getaddrinfo", "freeaddrinfo"):
        code = code.replace("{" + name + "}", hex(program.address("ws2_32.dll!" + name)))
    code = code.replace("{NtDeviceIoControlFile}", str(program.source.numbers["NtDeviceIoControlFile"]))
    program.source.place(INJECTED, asm(f"org {INJECTED:#x}\n" + code))
    program.source._pages.clear()
    world = kernel.World(hosts=dict(known))
    return explore.explore(program.process, engine.State(program.source.start(), world=world, last_unbacked=INJECTED))


def test_from_one_server_to_the_next():
    base, *branches = loader("a.example", "b.example")
    assert [(e.name, e.target) for e in base.events[:-1]] == [(INFO_CALL, "a.example"), (INFO_CALL, "b.example")]
    assert base.stop == "thread function returned"
    seen = [[(e.target, e.action, e.basis) for e in branch.events if e.action] for branch in branches]
    assert seen[0] == [("a.example", "found", "forced"), ("192.0.2.1:5183", "connect", "assumed")]
    assert ("192.0.2.1:5183", "connect", "forced") in [s[0] for s in seen]
    assert [("b.example", "found", "forced"), ("192.0.2.1:5183", "connect", "assumed")] in seen
    assert branches[0].new[0].target == "a.example"  # the output shows that the address is made up


def test_many_servers_are_no_loop_but_one_is():
    assert loader(*(f"{letter}.example" for letter in "abcdefgh"))[0].stop == "thread function returned"
    assert loader(*["a.example"] * 8)[0].stop == "loop: same call 4 times"
    hosts = {f"{letter}.example": f"192.0.2.{i}" for i, letter in enumerate("abcdefgh")}
    found = loader(*hosts, known=hosts)[0]  # every result is freed, and that is no loop either
    assert found.stop == "thread function returned" and [e.target for e in found.events].count("192.0.2.7:5183") == 1


def test_too_many_servers_end_at_the_limit_of_system_calls():
    """What is answered as a whole counts like a system call."""
    base = loader(*(f"host{i}.example" for i in range(500)))[0]
    assert base.stop == "event limit reached" and len(base.events) == engine.Limits.syscalls + 1


def test_the_same_lookup_after_something_new_is_no_loop():
    program = Program()
    program.put(NAME, b"www.example.com\0")
    program.source.place(INJECTED, asm(f"""
    sub rsp, 0x38
    xor ebx, ebx
    next: mov ecx, {NAME:#x}
    xor edx, edx
    xor r8d, r8d
    lea r9, [rsp+0x30]
    mov eax, {program.address(INFO_CALL):#x}
    call rax
    inc ebx
    cmp ebx, 3
    jne next
    mov rax, {program.source.kernel32["Ticks"]:#x}
    call rax
    jmp next"""))
    run = engine.Engine(program.process, engine.State(program.source.start(), last_unbacked=INJECTED)).run()
    assert run.stop == "loop: same call 4 times" and [e.name for e in run.events].count(INFO_CALL) == 6


def test_different_records_of_one_host_are_no_loop():
    program = Program()
    program.put(NAME, b"www.example.com\0")
    program.source.place(INJECTED, asm(f"""
    sub rsp, 0x38
    mov ebx, 6
    next: mov ecx, {NAME:#x}
    mov edx, ebx
    xor r8d, r8d
    xor r9d, r9d
    lea rax, [rsp+0x30]
    mov [rsp+0x20], rax
    mov [rsp+0x28], r8
    mov eax, {program.address(DNS_CALL):#x}
    call rax
    dec ebx
    jnz next
    add rsp, 0x38
    ret"""))
    run = engine.Engine(program.process, engine.State(program.source.start(), last_unbacked=INJECTED)).run()
    assert run.stop == "thread function returned" and len(run.events) == 7 and len(run.questions) == 1


def test_random_arguments_do_no_harm():
    rng = random.Random(14)
    odd = (0, 1, 0x10000, NAME, NAME + 1, SERVICE, HINTS, RESULT, CONTEXT + 0xFF9, CONTEXT - 3, NOWHERE, 1 << 63, (1 << 64) - 1, (1 << 47) - 2, STACK, INJECTED)
    for width in (8, 4):
        programs = Program(width), Program(width, gone=True)
        for turn in range(300):
            program, name = programs[turn % 2], rng.choice(list(lookup.FUNCTIONS))
            text = rng.choice(("www.example.com", "192.0.2.7", "x", "8443", "."))
            for place in (NAME, SERVICE):
                program.put(place, encoded(name, text))
            program.put(HINTS, struct.pack("<4I", *(rng.choice((0, 1, 2, 4, 23, 0xFFFFFFFF)) for _ in range(4))))
            args = [rng.choice(odd) & (1 << 8 * width) - 1 for _ in range(6)]
            state = program.state(name, *args)
            for trace in explore.explore(program.process, state, 2, 2, engine.Limits(blocks=1000, seconds=2)):
                assert trace.stop


# --- OutputDebugString ------------------------------------------------------------------------


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("name", DEBUG)
def test_a_message_for_a_debugger(name, width):
    """Nobody listens, and nothing else happens.  Text that could be the name of a server is no question."""
    program = Program(width)
    program.put(CONTEXT, bytes(0xE00))
    program.put(NAME, encoded(name, "www.example.com"))
    before = program.state(name, NAME)
    run = program.call(name, NAME)
    event = run.events[0]
    assert (event.kind, event.name, event.caller, event.target) == ("api", name, hex(INJECTED + 2), "")
    assert event.detail == ("L" if name.endswith("W") else "") + "'www.example.com'"
    assert (event.result, event.basis) == ("0x0 (cut short: no debugger)", "assumed")
    assert len(run.events) == 2 and not run.questions and last_error(program, run) == 0
    changed = {register for register, value in before.regs.items() if run.reg(register) != value}
    assert changed == {"rax", "rip"} | ({"rsp"} if width == 4 else set())


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("name", DEBUG)
def test_a_message_that_is_none(name, width):
    """No text, no memory, no end: the function does not read it, so it returns all the same."""
    program = Program(width)
    program.put(CONTEXT, b"\xb0\xa1" * 0x800)  # up to the end of the memory
    for address in (0, 1, CONTEXT, CONTEXT + 0xFFF, NOWHERE, 1 << 63, (1 << 64) - 1):
        address &= (1 << 8 * width) - 1
        run = program.call(name, address)
        assert (run.events[0].detail, run.events[0].result) == (hex(address), "0x0 (cut short: no debugger)")


def with_handlers(width):
    """What AddVectoredExceptionHandler leaves in the PEB."""
    program = Program(width)
    program.put(CONTEXT, bytes(0x1000))
    program.put(NAME, b"still here\0")
    if width == 4:
        program.put(TEB32 + 0x30, struct.pack("<I", CONTEXT + 0x700))
    program.put(CONTEXT + 0x728 if width == 4 else fakewin.PEB + 0x50, b"\4")
    return program


@pytest.mark.parametrize("module", (None, "app.exe"))
@pytest.mark.parametrize("name", DEBUG)
def test_handlers_of_the_program_see_the_message(name, module):
    """Only the real function calls them, so it runs."""
    program = with_handlers(8)
    if module:
        program.source.modules.append(fakewin.Module(INJECTED, 0x1000, module))
    run = program.call(name, NAME)
    assert run.reg("rax") == REAL and "no debugger" not in "".join(event.result for event in run.events)
    program.put(fakewin.PEB + 0x50, b"\xfb")  # everything but handlers
    assert program.call(name, NAME).reg("rax") == 0


@pytest.mark.parametrize("name", DEBUG)
def test_handlers_that_are_not_called(name):
    """32-bit exceptions cannot be followed.  The result says what is missing."""
    event = with_handlers(4).call(name, NAME).events[0]
    assert (event.result, event.basis) == ("0x0 (cut short: no debugger, but the program has exception handlers)", "assumed")


def test_the_function_for_utf_16_calls_the_other_one():
    """That is no message of a library: handlers see both exceptions."""
    program = with_handlers(8)
    program.put(program.address(DEBUG[3]), asm(f"sub rsp, 0x28\nmov eax, {program.address(DEBUG[2]):#x}\ncall rax\nadd rsp, 0x28\nret"))
    run = program.call(DEBUG[3], NAME)
    assert run.reg("rax") == REAL and [event.kind for event in run.events] == ["api", "stop"]


@pytest.mark.parametrize("callback", (False, True))
def test_a_library_has_a_message(callback):
    """If the real function were cut short, the library would be as well.  Code that it calls back is no library."""
    program, base = with_handlers(8), 0x75000000
    code = f"sub rsp, 0x28\nmov ecx, {NAME:#x}\nmov eax, {program.address(DEBUG[0]):#x}\ncall rax\nmov eax, 0x55\nadd rsp, 0x28\nret"
    library = f"sub rsp, 0x28\nmov eax, {INJECTED + 0x100:#x}\ncall rax\nadd rsp, 0x28\nret" if callback else code
    program.source.modules.append(fakewin.Module(base, 0x1000, "system.dll"))
    program.source.add_region(fakewin.Region(base, base + 0x1000, "PAGE_EXECUTE_WRITECOPY", False, "\\Windows\\system.dll"), asm(library))
    program.source.place(INJECTED, asm(f"mov eax, {base:#x}\ncall rax\nint3").ljust(0x100, b"\xcc") + asm(code))
    run = engine.Engine(engine.Process(program.source), program.state(DEBUG[0])).run()
    skipped = "0x0 (cut short: no debugger, but the program has exception handlers)"
    assert [event.result for event in run.events[:2]] == ["0x55", f"{REAL:#x}" if callback else skipped]


def messages(count):
    program = Program()
    program.put(NAME, b"still here\0")
    program.source.place(INJECTED, asm(f"""
    sub rsp, 0x28
    mov ebx, {count}
    next: mov ecx, {NAME:#x}
    mov eax, {program.address(DEBUG[0]):#x}
    call rax
    dec ebx
    jnz next
    add rsp, 0x28
    ret"""))
    return engine.Engine(program.process, engine.State(program.source.start(), last_unbacked=INJECTED)).run()


def test_messages_are_no_loop():
    """A program may well say the same between things that differ.  One that does nothing else still comes to an end."""
    run = messages(20)
    assert run.stop == "thread function returned" and len(run.events) == 21
    run = messages(1 << 30)
    assert run.stop == "event limit reached" and len(run.events) == engine.Limits.syscalls + 1


def test_a_dll_has_a_message():
    program = Program()
    program.source.modules.append(fakewin.Module(INJECTED, 0x1000, "app.exe"))
    run = program.call(DEBUG[0], NAME)
    assert run.events[0].caller == "app.exe+0x2" and "no debugger" in run.events[0].result


# --- the name of the user ----------------------------------------------------------------------

USERS = ["advapi32.dll!GetUserNameA", "advapi32.dll!GetUserNameW"]
ANSWER, ROOM, PARAMETERS, VARIABLES = CONTEXT + 0x500, CONTEXT + 0x5F0, CONTEXT + 0x800, 0x500000
BEFORE = {"=C:": "C:\\work", "TEMP": "C:\\TEMP", "USERNAME2": "nobody", "USERPROFILE": "C:\\Users\\other"}


def whose(name, width=8, room=0x101, gone=True, buffer=ANSWER, p_room=ROOM, end="\0\0", pages=2, variables=VARIABLES, **entries):
    """A program with these environment variables asks for the name of its user."""
    program = Program(width, gone=gone)
    program.put(CONTEXT, bytes(0x1000))
    program.put(ANSWER, b"\xcc" * 0xF0 + struct.pack("<I", room))
    program.put(TEB + 0x68 if width == 8 else TEB32 + 0x34, struct.pack("<I", 5))  # LastErrorValue
    text = "\0".join(f"{key}={value}" for key, value in {**BEFORE, **entries}.items()) + end
    data = text.encode("utf-16-le")
    program.source.add_region(fakewin.Region(VARIABLES, VARIABLES + 0x4000, "PAGE_READWRITE", False), data[: pages * 0x1000 - VARIABLES % 0x1000])
    pointer = lambda value: value.to_bytes(width, "little")  # noqa: E731
    if width == 4:
        program.put(TEB32 + 0x30, pointer(CONTEXT + 0x700))
    program.put(fakewin.PEB + 0x20 if width == 8 else CONTEXT + 0x710, pointer(PARAMETERS))
    program.put(PARAMETERS + (0x80 if width == 8 else 0x48), pointer(variables))
    run = program.call(name, buffer, p_room)
    return run.reg("rax"), run.read(ANSWER, 0xF0).rstrip(b"\xcc"), struct.unpack("<I", run.read(ROOM, 4))[0], last_error(program, run), run.events[0]


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("name", USERS)
def test_the_user_is_named_if_the_function_is_cut_short(name, width):
    """The process that everybody logs on with would tell the name, but nobody can ask it.  The environment has it, too."""
    for key, room in (("USERNAME", 0x101), ("UserName", 12), ("USERNAME", 0xFFFFFFFF)):  # exactly as much as is needed: 11 letters and a 0
        value, text, size, error, event = whose(name, width, room, **{key: "sample.user"}, WINDIR="C:\\Windows")
        assert (value, text, size, error) == (1, encoded(name, "sample.user"), 12, 5)
        assert event.result.startswith("0x1 (cut short: ") and event.result.endswith("; user sample.user, from the variable USERNAME)")
        assert event.basis == "assumed" and not event.target


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("name", USERS)
def test_a_buffer_that_is_too_small_for_the_user(name, width):
    """GetUserNameA tells twice the size, as the real one does."""
    for more in ({"room": 11}, {"room": 0}, {"buffer": 0}):
        value, text, size, error, event = whose(name, width, USERNAME="sample.user", **more)
        assert (value, text, size, error) == (0, b"", 24 if name.endswith("A") else 12, 122)
        assert event.result.endswith("; user sample.user, from the variable USERNAME, needs a larger buffer)") and event.basis == "assumed"


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("name", USERS)
def test_the_code_of_the_function_comes_first(name, width):
    value, text, size, _, event = whose(name, width, gone=False, USERNAME="sample.user")
    assert (value, text, size, event.result, event.basis) == (REAL, b"", 0x101, hex(REAL), "")


@pytest.mark.parametrize("more", (
    {}, {"USERNAME": ""}, {"USERNAME": "SAMPLE-PC$"}, {"USERNAME": "x" * 257}, {"USERNAME": "sample.user", "variables": 0},
    {"USERNAME": "sample.user", "variables": NOWHERE}, {"USERNAME": "sample.user", "p_room": 0},
    {"LONG": "x" * 0x7F0, "USERNAME": "sample.user", "pages": 1}, {"USERNAME": "sample.user", "end": "", "pages": 1, "variables": VARIABLES + 0x3000},
))  # fmt: skip
@pytest.mark.parametrize("name", USERS)
def test_users_that_are_not_known(name, more):
    """``$`` is at the end of the name that a computer has in its domain, which is what services of the system find there."""
    value, text, size, error, event = whose(name, **more)
    assert (value, text, size, error) == (0, b"", 0x101, 5)
    assert event.result.endswith("; the user name is not known)") and event.basis == "assumed"


def test_the_end_of_the_environment_is_missing():
    """What is before the gap still counts, but not the variable that it cuts off."""
    start = len("\0".join(f"{key}={value}" for key, value in BEFORE.items()))
    long = 0x800 - start - len("\0LONG=") - len("\0USERNAME=sam")
    assert whose(USERS[1], pages=1, LONG="x" * long, USERNAME="sample.user")[0] == 0
    assert whose(USERS[1], pages=1, USERNAME="sample.user", LONG="x" * 0x800)[:2] == (1, encoded(USERS[1], "sample.user"))
    assert whose(USERS[1], LONG="x" * long, USERNAME="sample.user")[0] == 1


def test_a_user_whose_name_needs_utf_16():
    """Which letters GetUserNameA would show depends on the settings of the computer."""
    assert whose(USERS[1], USERNAME="us\xe9r")[:3] == (1, encoded(USERS[1], "us\xe9r"), 5)
    assert whose(USERS[0], USERNAME="us\xe9r")[:2] == (0, b"")


# --- a thread that is in such a function when the image is taken ------------------------------

LIBRARY = """
org {base:#x}
getaddrinfo:                    ; keeps its arguments in registers and on the stack, as compilers do
    mov [rsp+8], rbx
    mov [rsp+0x18], rsi
    push rdi
    push r14
    sub rsp, 0x38
    mov r14, r9
    mov rdi, r8
    mov [rsp+0x30], rdx
    mov rbx, rcx
    test rdi, rdi
    jnz .hints
    xor esi, esi
    jmp .go
.hints:
    mov esi, [rdi+4]
.go:
    call middle
    test eax, eax
    jnz .failed
    mov rbx, [rsp+0x50]
    mov rsi, [rsp+0x60]
    add rsp, 0x38
    pop r14
    pop rdi
    ret
.failed:
    mov [rsp+0x20], esi
    mov rbx, [rsp+0x50]
    mov rsi, [rsp+0x60]
    add rsp, 0x38
    pop r14
    pop rdi
    ret
align 0x100
middle:                         ; restores its registers through r11, and has more than one way to the end
    mov rax, rsp
    mov [rax+8], rbx
    mov [rax+0x10], rbp
    push r12
    push r13
    push r15
    sub rsp, 0x40
    movaps [rax-0x28], xmm6
    mov ebp, 0x11111111
    mov r12, -1
    xor r13d, r13d
    mov r15, rcx
    xorps xmm6, xmm6
    call [system]
    cmp eax, 5
    je .second
    test eax, eax
    js .third
.first:
    lea r11, [rsp+0x40]
    movaps xmm6, [r11-0x10]
    mov rbx, [r11+0x20]
    mov rbp, [r11+0x28]
    mov rsp, r11
    pop r15
    pop r13
    pop r12
    ret
.second:
    mov [rsp+0x20], rsi         ; a register that is saved only now
    mov rsi, rbp
    call middle
    mov rsi, [rsp+0x20]
    jmp .first
.third:
    int 0x29
align 0x100
other:                          ; a big frame that nobody writes to
    sub rsp, 0x208
    call [system]
    add rsp, 0x208
    ret
align 16
system: dq {wait:#x}
"""
CALLER = """
    mov rbx, 0x1111
    mov rbp, 0x2222
    mov rsi, 0x3333
    mov rdi, 0x4444
    mov r12, 0x5555
    mov r13, 0x6666
    mov r14, 0x7777
    mov r15, 0x8888
    mov rax, 0x99999999
    movq xmm6, rax
    sub rsp, 0x48
    mov ecx, {NAME:#x}
    mov edx, {SERVICE:#x}
    mov r8d, {HINTS:#x}
    mov r9d, {RESULT:#x}
    lea rax, [later]             ; as if left on the stack by an earlier call
    mov [rsp-0x28], rax
    mov eax, {getaddrinfo:#x}
    call rax
    test eax, eax
    jnz .missing
    mov r10d, 0x7C
    mov eax, {NtClose:#x}
    syscall
.missing:
    mov ecx, 5000
    mov rax, {Sleep:#x}
    call rax
later:
    mov eax, {other:#x}
    call rax
    add rsp, 0x48
    ret
"""
KEPT = {"rbx": 0x1111, "rbp": 0x2222, "rsi": 0x3333, "rdi": 0x4444, "r12": 0x5555, "r13": 0x6666, "r14": 0x7777, "r15": 0x8888, "ymm6": 0x99999999}


def frozen(calls=1, host=b"www.example.com\0", library=LIBRARY, tables=0):
    """The registers of a thread that is in its first, second, ... system call, and the process.

    ``tables``: where the .pdata of the library begins, 0x1000 for the right place.
    """
    source = FakeProcess(b"\xc3")
    code = asm(library.format(base=WS2_32 + 0x1000, wait=source.ntdll["NtRemoveIoCompletion"]))
    if tables:
        code = code.ljust(0xF00, b"\0") + struct.pack("<3I", 0x1100, 0x1200, 0x1000 + code.index(UNWIND) if UNWIND in code else 0)
    image = bytearray(fakewin.make_pe("ws2_32.dll", code, {"getaddrinfo": 0x1000, "other": 0x1200}))
    if tables:
        struct.pack_into("<II", image, 0x98 + 112 + 8 * 3, tables + 0xF00, 12)
    places = {"getaddrinfo": WS2_32 + 0x1000, "other": WS2_32 + 0x1200, "Sleep": source.kernel32["Sleep"], "NtClose": source.numbers["NtClose"]}
    source = FakeProcess(asm(f"org {INJECTED:#x}\n" + CALLER.format(NAME=NAME, SERVICE=SERVICE, HINTS=HINTS, RESULT=RESULT, **places)))
    source.modules.append(fakewin.Module(WS2_32, len(image), "ws2_32.dll"))
    source.add_region(fakewin.Region(WS2_32, WS2_32 + len(image), "PAGE_EXECUTE_WRITECOPY", False, "\\Windows\\System32\\ws2_32.dll"), bytes(image))
    page = bytearray(source.data[CONTEXT])
    page[: len(host)] = host
    page[0x200:0x204], page[0x300:0x310] = b"443\0", struct.pack("<4I", 0, 2, 1, 6)
    source.data[CONTEXT] = bytes(page)
    process = engine.Process(source)
    process.lookups = {}  # as on the real computer
    run = engine.Engine(process, engine.State(source.start(), last_unbacked=INJECTED), explore=False)
    for _ in range(calls):  # the kernel says yes to all calls before the last one
        run.stop = ""
        run.set_reg("rax", 0)
        assert run.run().stop == "thread waits for an I/O completion"
    now = run.snapshot()
    source.data.update(now.pages)
    source._pages.clear()
    return engine.State({**now.regs, "rax": 0}), source


def test_nothing_is_guessed_about_the_way_back():
    """Code from which the registers of the caller or the arguments do not follow for certain."""
    for old, new in (
        ("    mov r14, r9\n", ""),  # an argument that is kept nowhere
        ("    mov r14, r9\n", "    mov r14, r9\n    inc r14\n"),  # or changed
        ("    mov r14, r9\n", "    mov r14d, r9d\n"),  # or only in part
        ("    pop rdi\n    ret\n.failed", "    pop rdi\n    pop rcx\n    ret\n.failed"),  # two ends that do not agree
        ("mov rbx, [r11+0x20]", "mov rbx, [r11+rcx+0x20]"),
        ("lea r11, [rsp+0x40]", "mov r11, [rsp+0x20]"),  # the stack pointer is lost
        ("    pop r12\n    ret\n.second", "    pop r12\n    jmp rax\n.second"),  # an end that is out of sight
    ):
        assert old in LIBRARY
        state, source = frozen(library=LIBRARY.replace(old, new, 1))
        assert waiting(state, source) == "NtRemoveIoCompletion" and state.pending, (old, new)
    # Two places for one argument, and the function that is called changes one of them
    twice = LIBRARY.replace("    mov rbx, rcx\n", "    mov rbx, rcx\n    mov [rsp+0x28], rcx\n")
    assert waiting(*frozen(library=twice)).endswith("getaddrinfo")
    changed = twice.replace("    mov r15, rcx\n", "    mov r15, rcx\n    inc qword [rsp+0x88]\n")
    assert waiting(*frozen(library=changed)) == "NtRemoveIoCompletion"


@pytest.mark.parametrize("host", (b"localhost\0", b"192.0.2.7\0", b"\0"))
def test_a_wait_of_a_lookup_that_is_not_answered(host):
    state, source = frozen(host=host)
    rsp = state.regs["rsp"]
    assert waiting(state, source) == "NtRemoveIoCompletion" and state.pending and state.regs["rsp"] == rsp


WORDS = 0x8000  # a stack with the numbers 0x5000, 0x5001, ...


@pytest.mark.parametrize("code, changes", (
    ("ret", {}),
    ("add rsp, 0x28\npop rbx\nret", {"rbx": 0x5005, "rsp": 6}),
    ("push rsi\npop rbx\nret", {"rbx": "rsi"}),
    ("call rax\nret", {}),
    ("mov [rsp+8], rsi\nmovaps [rsp+0x10], xmm6\nmov rbx, [rsp+8]\nmovups xmm7, [rsp+0x10]\nret", {"rbx": "rsi", "xmm7": "xmm6"}),
    ("jmp short .on\nint3\n.on: ret", {}),
    ("test eax, eax\njz .on\nud2\npop rbx\n.on: ret", {}),
    ("test eax, eax\njz .on\nint3\npop rbx\n.on: ret", {}),
    ("test eax, eax\njz .on\nret\n.on: pop rbx\nret", None),  # two ends, and only one can be right
    ("pop rcx\npush rcx\ncall rax\nmov rbx, rcx\nret", None),  # from here on, what is not known for certain
    ("mov rbx, [gs:rsp+8]\nret", None),
    ("mov rbx, [rsp+rax]\nret", None),
    ("mov rbx, [rel $+0x7020]\nret", None),
    ("movaps [rsp+0x10], xmm6\nmov rbx, [rsp+0x10]\nret", None),
    ("mov [rsp+0xC], rsi\nmov rbx, [rsp+8]\nret", None),
    ("mov [rsp+8], rsi\nmov [rsp+0xC], rdi\nmov rbx, [rsp+8]\nret", None),
    ("and qword [rsp+8], 0\nmov rbx, [rsp+8]\nret", None),
    ("mov ebx, [rsp+8]\nret", None),
    ("lea ebx, [rsp+8]\nret", None),
    ("mov rsp, rax\npop rbx\nret", None),
    ("push rax\npop rsp\npop rbx\nret", None),
    ("inc rbx\nret", None),
    ("nop", None),  # the end is not in the image
))  # fmt: skip
def test_code_is_followed_to_its_end(code, changes):
    code = asm("org 0\n" + code)
    memory = {0x1000 - len(code): code, WORDS: b"".join(struct.pack("<Q", 0x5000 + i) for i in range(64))}

    def read(address, size):
        return next((data[address - start :][:size] for start, data in memory.items() if start <= address and address + size <= start + len(data)), None)

    before = {name: name for name in [*retrace.KEPT, *retrace.VECTORS]}
    after = retrace.leave(read, {**before, "rip": 0x1000 - len(code), "rsp": WORDS})
    if changes is None:
        assert after is None
    else:
        used = changes.pop("rsp", 0)
        assert after == {**before, "rip": 0x5000 + used, "rsp": WORDS + 8 * used + 8, **changes}


# The end of the second function is out of sight, but .pdata says what it did at its beginning
UNWIND = bytes((1, 25, 10, 0, 25, 0x68, 3, 0, 25, 0x54, 13, 0, 25, 0x34, 12, 0, 21, 0x72, 17, 0xF0, 15, 0xD0, 13, 0xC0))
TABLED = LIBRARY.replace("    pop r12\n    ret\n.second", "    pop r12\n    jmp rax\n.second") + f"db {', '.join(map(str, UNWIND))}\n"


def test_tables_are_used_where_they_are():
    state, source = frozen(library=TABLED, tables=0x1000)
    assert waiting(state, source).endswith("getaddrinfo")  # which has no entry itself
    assert {name: state.regs[name] for name in KEPT} == KEPT
    assert waiting(*frozen(library=TABLED)) == "NtRemoveIoCompletion"
    assert waiting(*frozen(library=TABLED, tables=0x700000)) == "NtRemoveIoCompletion"
    assert waiting(*frozen(tables=0x700000)).endswith("getaddrinfo")  # the usual case: they are missing, the code is not


OTHER = CONTEXT + 0x80
CHOICE = "    test rdi, rdi\n", "    cmp dword [rdi+4], 2\n    je .cold\n.back:\n    test rdi, rdi\n"
COLD = "\nalign 0x100\nmiddle:"


@pytest.mark.parametrize("changes", (
    (CHOICE, (COLD, f"\n.cold:\n    mov ebx, {OTHER:#x}\n    jmp .back" + COLD)),  # another name, on a way that is not the first one found
    (CHOICE, (COLD, "\n.cold:\n    lea r14, [rsp+0x28]\n    jmp .back" + COLD)),  # another place for the result
    (CHOICE, (COLD, "\n.cold:\n    mov qword [rsp+0x30], 0\n    jmp .back" + COLD)),  # what is kept on the stack
    ((".go:\n", f".go:\n    cmp ebx, {OTHER:#x}\n    je .call\n    mov ebx, {OTHER:#x}\n    jmp .go\n.call:\n"),),  # in the second turn of a loop
    ((CHOICE[0], "    lea rax, [rel .cold]\n    test rdi, rdi\n    jz .back\n    jmp rax\n.back:\n    test rdi, rdi\n"),
     (COLD, f"\n.cold:\n    mov ebx, {OTHER:#x}\n    jmp .back" + COLD)),  # a way that is out of sight
    ((CHOICE[0], f"    cmp dword [rdi+4], 77\n    je {NOWHERE:#x}\n    test rdi, rdi\n"),),  # the same: a page that is missing
    ((CHOICE[0], "    push rax\n    test rdi, rdi\n    jz .back\n    pop rax\n.back:\n    test rdi, rdi\n"),),  # the stack is not known
    (("    mov rbx, rcx\n", "    mov [rsp+0x80], rcx\n"),),  # kept in memory that is not its own
    (("    mov rbx, rcx\n", "    mov [rsp+0x28], rcx\n    lea rcx, [rsp+0x28]\n"),
     ("    mov r15, rcx\n", f"    mov qword [rcx], {OTHER:#x}\n    mov r15, rcx\n")),  # the function that is called was told where the name is
    (("    mov rbx, rcx\n", "    mov [rsp+0x28], rcx\n    lea rcx, [rsp+0x28]\n    call .change\n    mov rbx, [rsp+0x28]\n"),
     (COLD, f"\n.change:\n    mov dword [rcx], {OTHER:#x}\n    ret" + COLD)),  # the same, before the call that waits
    (("    mov rbx, rcx\n", "    mov [rsp+0x28], rcx\n"), CHOICE, (COLD, "\n.cold:\n    lea rcx, [rsp+0x28]\n    jmp .back" + COLD),
     ("    mov r15, rcx\n", f"    mov qword [rcx], {OTHER:#x}\n    mov r15, rcx\n")),  # the same, on one way only
    (("    mov rbx, rcx\n", "    mov [rsp+0x20], rcx\n"), ("    mov r15, rcx\n", f"    mov r15, rcx\n    mov qword [rsp+0x80], {OTHER:#x}\n")),  # its own argument
    (("    mov rbx, rcx\n", "    mov [rsp+0x28], rcx\n    lea rcx, [rsp+0x20]\n"),
     ("    mov r15, rcx\n", f"    mov qword [rcx+8], {OTHER:#x}\n    mov r15, rcx\n")),  # a member of a structure
    (("    mov rbx, rcx\n", f"    mov [rsp+0x28], rcx\n    mov eax, [r8+4]\n    mov dword [rsp+rax*8+0x18], {OTHER:#x}\n    mov rbx, [rsp+0x28]\n"),),  # an item of an array
    (("    mov rbx, rcx\n", f"    mov [rsp+0x28], rcx\n    lea rax, [rsp+0x20]\n    add rax, 8\n    mov dword [rax], {OTHER:#x}\n    mov rbx, [rsp+0x28]\n"),),  # through a pointer
    (("    mov [rsp+0x30], rdx\n", "    mov [rsp+0x58], rdx\n"),
     ("    mov rbx, rcx\n", f"    mov rbx, rcx\n    lea rcx, [rsp+0x20]\n    call .where\n    mov [rsp+0x28], rbx\n    mov rax, [rsp+0x20]\n"
      f"    mov dword [rax], {OTHER:#x}\n    mov rbx, [rsp+0x28]\n    lea rcx, [rsp+0x20]\n"),
     ("    mov r15, rcx\n", "    mov qword [rcx], 0x1234\n    mov r15, rcx\n"),
     (COLD, "\n.where:\n    lea rax, [rcx+8]\n    mov [rcx], rax\n    ret" + COLD)),  # through a pointer that is another one by now
    (("    mov [rsp+8], rbx\n", "    cmp dword [r8+4], 77\n    je .on\n    lea rax, [rel .cold]\n    jmp rax\n.on:\n    mov [rsp+8], rbx\n"),
     (COLD, f"\n.cold:\n    mov ecx, {OTHER:#x}\n    jmp .on" + COLD)),  # out of sight before the stack is used
    *((("    mov rbx, rcx\n", f"    mov [rsp+0x28], rcx\n    mov eax, {OTHER:#x}\n    {store}\n"),) for store in (  # stores that capstone does not call one
        "movq xmm0, rax\n    movq [rsp+0x28], xmm0", "movq xmm0, rax\n    movlhps xmm0, xmm0\n    movhps [rsp+0x28], xmm0",
        "mov rbx, rax\n    mov rax, rcx\n    lock cmpxchg [rsp+0x28], rbx", "push rax\n    pop qword [rsp+0x28]")),
    (("    mov rbx, rcx\n", f"    mov rax, rcx\n    mov ebx, {OTHER:#x}\n    push rbx\n    lock cmpxchg [rsp], rbx\n    pop rbx\n    mov rbx, rax\n"),),  # nor this change of rax
    (("    mov rbx, rcx\n", f"    mov [rsp+0x28], rcx\n    mov rax, rsp\n    add rax, 0x28\n    mov dword [rax], {OTHER:#x}\n"),),  # an address without lea
))  # fmt: skip
def test_arguments_that_may_have_changed(changes):
    library = LIBRARY
    for old, new in changes:
        assert old in library
        library = library.replace(old, new, 1)
    state, source = frozen(host=b"www.example.com".ljust(OTHER - NAME, b"\0") + b"other.example.com\0", library=library)
    regs = dict(state.regs)
    assert waiting(state, source) == "NtRemoveIoCompletion" and state.pending
    assert {**state.regs, "rip": 0, "rax": 0} == {**regs, "rip": 0, "rax": 0}


@pytest.mark.parametrize("changes", (
    ((CHOICE[0], "    cmp dword [rdi+4], 2\n    je .cold\n.back:\n    test rdi, rdi\n"), (COLD, "\n.cold:\n    xor eax, eax\n    jmp .back" + COLD)),
    (("    mov rbx, rcx\n", "    mov [rsp+0x28], rcx\n"),),
    (("    mov rbx, rcx\n", "    mov [rsp+0x58], rcx\n    lea rcx, [rsp+0x38]\n"),),  # the return address is between them
    (("    mov rbx, rcx\n", "    mov [rsp+0x28], rcx\n    cmp dword [rsp+0x28], 0\n"),),  # only read
))  # fmt: skip
def test_arguments_that_are_the_same_on_all_ways(changes):
    library = LIBRARY
    for old, new in changes:
        library = library.replace(old, new, 1)
    state, source = frozen(library=library)
    assert waiting(state, source).endswith("getaddrinfo") and state.regs["rcx"] == NAME


@pytest.mark.parametrize("change, known", (("", True), ("    mov [rsp+0x6C], esi\n", True), ("    mov [rsp+0x70], rsi\n", False), ("    mov [rsp+0x7C], esi\n", False), ("    lea rax, [rsp+0x78]\n", False)))
def test_arguments_on_the_stack(change, known):
    """The fifth and sixth are where the caller put them, unless the function used the room for something else."""
    state, source = frozen(library=LIBRARY.replace("    mov r14, r9\n", "    mov r14, r9\n" + change, 1))
    assert (retrace.rewind(source, {WS2_32 + 0x1000: DNS_CALL}, state.regs) is not None) == known


@pytest.mark.parametrize("name", lookup.FUNCTIONS)
def test_a_thread_is_not_taken_back_to_the_clipboard_or_the_user_name(name):
    """What it is about to get may be in the image already.  And what is near such a function is not a part of it."""
    state, source = frozen(library=LIBRARY)
    assert (retrace.rewind(source, {WS2_32 + 0x1000: name}, state.regs) is None) == any(word in name for word in ("Clipboard", "GlobalSize", "GetUserName"))


def test_tables_that_end_half_way(monkeypatch):
    def step(self, regs):
        regs["rsp"] += 8
        raise retrace.unwind.UnwindError

    monkeypatch.setattr(retrace.unwind.Unwinder, "step", step)
    state, source = frozen(tables=0x1000)
    assert waiting(state, source).endswith("getaddrinfo") and {name: state.regs[name] for name in KEPT} == KEPT


def test_beginning_and_end_have_to_agree(monkeypatch):
    leave = retrace.leave

    def wrong(read, regs):
        after = leave(read, regs)
        return after and {**after, "rsp": after["rsp"] + 8}

    monkeypatch.setattr(retrace, "leave", wrong)
    assert waiting(*frozen()) == "NtRemoveIoCompletion"


def test_no_way_back_to_a_function_whose_code_runs():
    """GetUserName asks another process, and many functions next to it do that as well."""
    state, source = frozen()
    assert retrace.rewind(source, {WS2_32 + 0x1000: INFO_CALL}, state.regs)
    assert retrace.rewind(source, {WS2_32 + 0x1000: USERS[0]}, state.regs) is None


def test_no_way_back_in_a_32_bit_program():
    state, source = frozen()
    source.wow64 = True
    assert retrace.rewind(source, {WS2_32 + 0x1000: INFO_CALL}, state.regs) is None


def test_missing_pages_on_the_way_back():
    for page in (WS2_32 + 0x1000, STACK + 0xFF000, INJECTED):
        state, source = frozen()
        next(r for r in source.regions if r.start == STACK).private = False  # what is missing is not zero
        lookups = engine.Process(source).lookups
        assert lookups and retrace.rewind(source, lookups, state.regs)
        source.data.pop(page, None)
        source._pages.clear()
        assert (retrace.rewind(source, lookups, state.regs) is None) == (page == WS2_32 + 0x1000)
        assert retrace.rewind(source, {NOWHERE: INFO_CALL}, state.regs) is None  # no such address on the whole stack
    assert retrace.rewind(source, lookups, {**state.regs, "rsp": NOWHERE}) is None


def waiting(state, source):
    return engine.Process(source).waiting_in(state)


def test_a_thread_goes_back_to_the_start_of_the_lookup():
    state, source = frozen()
    assert state.regs["rbp"] == 0x11111111  # the registers are those of the library
    del state.regs["ymm9"]  # not known, and must not become something else
    assert waiting(state, source) == "NtRemoveIoCompletion for ws2_32.dll!getaddrinfo"
    assert {name: state.regs[name] for name in KEPT} == KEPT
    assert [state.regs[name] for name in ("rip", "rcx", "rdx", "r8", "r9")] == [WS2_32 + 0x1000, NAME, SERVICE, HINTS, RESULT]
    assert all(isinstance(value, int) for value in state.regs.values()) and "ymm9" not in state.regs
    assert source.read(state.regs["rsp"], 8) == struct.pack("<Q", state.last_unbacked)
    base, branch, *_ = explore.explore(engine.Process(source), state)
    assert (base.events[0].target, base.events[0].caller) == ("www.example.com", hex(state.last_unbacked))
    assert "host not found" in base.events[0].result and "5000 ms (skipped)" in [e.detail for e in base.events]
    assert "192.0.2.1)" in branch.events[0].result
    assert [(e.name, e.target) for e in branch.new] == [(INFO_CALL, "www.example.com"), ("NtClose", "<handle 0x7c>")]


def test_a_dll_had_called_the_lookup():
    for rewritten in (0, 16):  # one that was written anew is a DLL nevertheless
        state, source = frozen()
        source.modules.append(fakewin.Module(INJECTED, 0x1000, "app.dll"))
        source.rewritten = lambda address, count=rewritten: count
        assert waiting(state, source).endswith("getaddrinfo") and state.last_unbacked == 0
    state, source = frozen()
    source.modules.append(fakewin.Module(INJECTED, 0x1000, "app.exe"))
    source.program, source.rewritten = INJECTED, lambda address: address >> 12 == INJECTED >> 12  # this program was changed in memory
    assert waiting(state, source).endswith("getaddrinfo") and state.last_unbacked >> 12 == INJECTED >> 12


def test_what_an_earlier_lookup_left_on_the_stack():
    """The same return address is still there, but the thread waits in another function."""
    state, source = frozen(calls=2)
    regs = dict(state.regs)
    old = struct.unpack("<96Q", source.read(regs["rsp"], 0x300))
    assert any(0 < value - (WS2_32 + 0x1000) < 0x100 for value in old)
    assert waiting(state, source) == "NtRemoveIoCompletion" and state.pending
    assert {**state.regs, "rip": 0, "rax": 0} == {**regs, "rip": 0, "rax": 0}


@pytest.mark.skipif(not TABLES, reason="THAW_ISF missing")
@pytest.mark.parametrize("isf", TABLES, ids=lambda p: p.name[:8])
def test_frozen_lookup_in_an_image(tmp_path, isf):
    state, source = frozen(calls=2)
    regs = {**state.regs, "start": INJECTED, "tid": 5000}
    (base,) = test_plugin.run(tmp_path, isf, winimage.build(isf, [(source, "demo.exe", {})], regs), "windows.thaw")
    assert base["Detail"].startswith("waiting in NtRemoveIoCompletion, called from 0x1f0")
    state, source = frozen()
    regs = {**state.regs, "start": INJECTED, "tid": 5000}
    base, found = test_plugin.run(tmp_path, isf, winimage.build(isf, [(source, "demo.exe", {})], regs), "windows.thaw")
    assert waiting(state, source).endswith("getaddrinfo")
    caller = hex(state.last_unbacked)
    assert base["Detail"] == f"waiting in NtRemoveIoCompletion for ws2_32.dll!getaddrinfo, called from {caller}, all registers recovered"
    first, second = base["__children"][0], found["__children"][0]
    assert (first["Call"], first["Caller"], first["Target"], first["Basis"]) == (INFO_CALL, caller, "www.example.com", "assumed")
    assert (found["Type"], found["Call"], found["Target"]) == ("what-if", INFO_CALL, "www.example.com")
    assert found["Result"] == "1 new" and found["__children"][1]["Call"] == "NtClose"
    assert second["Result"] == "0x0 (cut short: made-up address 192.0.2.1)" and second["Basis"] == "forced"
