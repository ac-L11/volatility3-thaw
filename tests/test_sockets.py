"""Requests to sockets.  The layout of their input depends on the size of a pointer in the process."""
import random
import struct
import time

import pytest
from fakewin import CONTEXT, INJECTED, FakeProcess
from test_core import trace, wow64
from thawcore import engine, kernel
from thawcore.nt.base import Handle

BIND, CONNECT, RECEIVE, SEND, AVAILABLE = 0x12003, 0x12007, 0x12017, 0x1201F, 0x12033
NEXT, HANDLES = 0x1200C, 0x12037
SOCKET, INPUT, LIST, STATUS, DATA = 0x70000, CONTEXT, CONTEXT + 0x100, CONTEXT + 0x200, CONTEXT + 0x400
ADDRESS = struct.pack("<H", 2) + struct.pack(">H", 443) + bytes((192, 0, 2, 7)) + bytes(8)
ADDRESS6 = struct.pack("<H", 23) + struct.pack(">HI", 8443, 0) + bytes.fromhex("20010db8000000000000000000000007") + bytes(4)
widths = pytest.mark.parametrize("width", (4, 8))


def pointers(width, *values):
    return struct.pack(f"<{len(values)}{'I' if width == 4 else 'Q'}", *values)


def start(width, reply=None):
    source = FakeProcess(b"\xc3")
    source.wow64 = width == 4
    state = engine.State(source.start(), world=kernel.World({SOCKET: Handle("socket", "\\Device\\Afd")}, SOCKET + 4), last_unbacked=INJECTED)
    return engine.Engine(engine.Process(source, reply), state)


def ask(run, code, data=b"", choice=None, at=INPUT, length=None, out=0, room=0, handle=SOCKET):
    """(status, basis, target, detail) of a request, and the status block it leaves."""
    run.write(at, data)
    run.write(STATUS, b"\xcc" * 16)
    args = [handle, 0, 0, 0, STATUS, code, at, len(data) if length is None else length, out, room, 0, 0]
    reply = kernel.answer(kernel.Call("NtDeviceIoControlFile", run, args, choice))
    return (reply.status, reply.basis, reply.target, reply.detail), struct.unpack("<QQ", run.read(STATUS, 16)), reply


@widths
def test_the_next_connection(width):
    """Nobody connects, unless a branch says so.  Then the address is made up, and it says so."""
    run = start(width)
    run.write(DATA, b"\xcc" * 40)
    waits, block, reply = ask(run, NEXT, out=DATA, room=20)
    assert waits == (0x103, "assumed", "\\Device\\Afd", "wait for a connection") and reply.stop == "thread waits for a connection"
    assert block == (0xCCCCCCCCCCCCCCCC,) * 2 and run.read(DATA, 40) == b"\xcc" * 40
    connects, block, reply = ask(run, NEXT, out=DATA, room=20, choice="client connects")
    assert connects == (0, "forced", "\\Device\\Afd", "a connection from 192.0.2.1:50000 (made up)") and block == (0, 20) and not reply.stop
    assert run.read(DATA, 40) == bytes.fromhex("01000000 0200c350 c0000201") + bytes(8) + b"\xcc" * 20
    small, block, _ = ask(run, NEXT, out=DATA, room=11)
    assert small == (0xC000000D, "image", "\\Device\\Afd", "room for a connection=0xb") and block == (0xCCCCCCCCCCCCCCCC,) * 2
    assert ask(run, NEXT, out=DATA, room=12)[2].stop == "thread waits for a connection"


@widths
def test_handles_that_only_old_transports_have(width):
    run, size = start(width), 2 * width
    run.write(DATA, b"\xcc" * 24)
    for wanted in (1, 2, 3):
        found, block, _ = ask(run, HANDLES, struct.pack("<I", wanted), out=DATA, room=size)
        assert found == (0, "assumed", "\\Device\\Afd", f"query handles={wanted:#x}: none") and block == (0, size)
        assert run.read(DATA, 24) == b"\xff" * size + b"\xcc" * (24 - size)
    for data, room, status in (((1,), size - 1, 0xC0000023), ((), size, 0xC0000023), ((0,), size, 0xC000000D), ((4,), size, 0xC000000D), ((5,), size, 0xC000000D)):
        reply, block, _ = ask(run, HANDLES, struct.pack(f"<{len(data)}I", *data), out=DATA, room=room)
        assert reply[:2] == (status, "image") and block == (0xCCCCCCCCCCCCCCCC,) * 2, (data, room)


def test_other_devices_have_other_requests():
    run = start(8)
    run.world.handles[SOCKET] = Handle("file", "\\Device\\Beep")
    for code in (NEXT, HANDLES):
        assert ask(run, code, struct.pack("<I", 1), out=DATA, room=20)[0] == (0xC0000002, "unmodelled", "\\Device\\Beep", f"code={code:#x}")


def buffers(run, width, *entries, flags=0, other=0):
    """Input of a send or a receive.  ``other`` are the flags in front of those that say how to receive."""
    run.write(LIST, b"".join(struct.pack("<I", length).ljust(width, b"\xcc") + pointers(width, address) for address, length in entries))
    return pointers(width, LIST) + struct.pack("<III", len(entries), other, flags)


@widths
@pytest.mark.parametrize("address, shown", [(ADDRESS, "192.0.2.7:443"), (ADDRESS6, "[2001:0db8:0000:0000:0000:0000:0000:0007]:8443")], ids=("IPv4", "IPv6"))
def test_where_a_connection_goes(width, address, shown):
    data = pointers(width, 1, 0x1111, 0x2222) + address
    run = start(width)
    refused, block, _ = ask(run, CONNECT, data)
    assert refused == (0xC0000236, "assumed", shown, "connect") and block == (0xC0000236, 0)
    accepted, block, _ = ask(run, CONNECT, data, "host accepts")
    assert accepted == (0, "forced", shown, "connect") and block == (0, 0)
    assert run.world.handles[SOCKET].name == shown
    assert ask(start(width), CONNECT, data, length=3 * width + 7)[0][2] == "?"  # ends in the address


@widths
def test_what_is_sent(width):
    run = start(width)
    run.write(DATA, b"GET / HTTP/1.0")
    sent, block, reply = ask(run, SEND, buffers(run, width, (DATA + 4, 10), (DATA, 3)))
    assert sent == (0, "assumed", "\\Device\\Afd", "send length=0xd") and block == (0, 13)
    assert (reply.data, reply.data_kind) == (b"/ HTTP/1.0GET", "network")


@widths
def test_what_is_received_without_a_reply(width):
    run = start(width)
    data = buffers(run, width, (DATA, 5), (DATA + 0x40, 5))
    nothing, block, _ = ask(run, RECEIVE, data)
    assert nothing == (0, "assumed", "\\Device\\Afd", "recv got=0x0") and block == (0, 0) and run.read(DATA, 5) == bytes(5)
    answered, block, _ = ask(run, RECEIVE, data, "host answers")
    assert answered == (0, "forced", "\\Device\\Afd", "recv got=0x5") and block == (0, 5) and run.read(DATA, 6) == b"AAAAA\0"


@widths
def test_what_is_received_of_a_reply(width):
    run = start(width, b"a reply in parts")
    entries = (DATA, 3), (DATA + 0x40, 4)
    seen = []
    for flags, other in ((0xA0, 0), (0x20, 0x80), (0xA0, 0), (0x20, 0)):  # the first and the third only look
        run.write(DATA, bytes(0x80))
        (*_, target, detail), block, _ = ask(run, RECEIVE, buffers(run, width, *entries, flags=flags, other=other))
        assert target == "\\Device\\Afd" and block == (0, 7)
        seen.append((detail, run.read(DATA, 4), run.read(DATA + 0x40, 5)))
    assert seen == [
        ("peek got=0x7 at 0x0", b"a r\0", b"eply\0"), ("recv got=0x7 at 0x0", b"a r\0", b"eply\0"),
        ("peek got=0x7 at 0x7", b" in\0", b" par\0"), ("recv got=0x7 at 0x7", b" in\0", b" par\0"),
    ]  # fmt: skip


def available(run, room=8, **more):
    """What ioctlsocket(FIONREAD) asks, and what is in its buffer then."""
    run.write(DATA, b"\xcc" * 12)
    answered, block, reply = ask(run, AVAILABLE, out=DATA, room=room, **more)
    return answered, block, reply.action, run.read(DATA, 12)


@widths
def test_how_much_of_a_reply_is_left(width):
    run = start(width, b"a reply in parts")
    left = []
    for flags in (None, 0x80, 0x20, 0x20, 0x20):  # what is received before the question; the first of them only looks
        if flags:
            ask(run, RECEIVE, buffers(run, width, (DATA, 7), flags=flags))
        answered, block, action, data = available(run)
        assert answered[:3] == (0, "supplied", "\\Device\\Afd") and (block, action) == ((0, 8), "available")
        assert data[4:] == bytes(4) + b"\xcc" * 4  # no urgent data, and nothing behind the two counts
        left.append((int.from_bytes(data[:4], "little"), answered[3]))
    assert left == [
        (16, "available=0x10 at 0x0"), (16, "available=0x10 at 0x0"), (9, "available=0x9 at 0x7"),
        (2, "available=0x2 at 0xe"), (0, "available=0x0 at 0x10"),
    ]  # fmt: skip
    assert available(run, handle=0x44)[0] == (0, "supplied", "<handle 0x44>", "available=0x10 at 0x0")  # another connection


@widths
def test_how_much_there_is_to_receive_is_not_known(width):
    """There is no reply, its size does not fit, or the handle is not a socket."""
    file = start(width, b"a reply")
    file.world.handles[SOCKET] = Handle("file", "\\??\\C:\\a")
    for run, room, name in ((start(width), 8, "\\Device\\Afd"), (start(width, b"a reply"), 7, "\\Device\\Afd"), (file, 8, "\\??\\C:\\a")):
        answered, block, action, data = available(run, room)
        assert answered == (0xC0000002, "unmodelled", name, "code=0x12033") and not action
        assert block == (0xCCCCCCCCCCCCCCCC,) * 2 and data == b"\xcc" * 12
        assert not kernel.alternatives(kernel.Call("NtDeviceIoControlFile", run, [SOCKET, 0, 0, 0, STATUS, AVAILABLE, 0, 0, DATA, room, 0, 0]))


ASK_AND_RECEIVE = f"""
    next: mov eax, {AVAILABLE:#x}
    call request
    test eax, eax
    js out
    mov eax, [{DATA:#x}]
    test eax, eax
    jz out
    mov [{LIST:#x}], eax         ; one buffer, just as long
    mov qword [{LIST:#x}+8], {DATA + 0x40:#x}
    mov qword [{INPUT:#x}], {LIST:#x}
    mov dword [{INPUT:#x}+8], 1
    mov eax, {RECEIVE:#x}
    call request
    jmp next
    out: ret
    request: sub rsp, 0x58
    mov qword [rsp+0x28], {STATUS:#x}
    mov [rsp+0x30], rax
    mov qword [rsp+0x38], {INPUT:#x}
    mov qword [rsp+0x40], 24
    mov qword [rsp+0x48], {DATA:#x}
    mov qword [rsp+0x50], 8
    mov r10d, 0x44
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov eax, {{NtDeviceIoControlFile}}
    syscall
    add rsp, 0x58
    ret
"""


@pytest.mark.parametrize("reply, expected", [
    (b"a reply", [("supplied", "available=0x7 at 0x0"), ("supplied", "recv got=0x7 at 0x0"), ("supplied", "available=0x0 at 0x7")]),
    (b"", [("supplied", "available=0x0 at 0x0")]),
    (None, [("unmodelled", "code=0x12033")]),
], ids=("reply", "empty reply", "no reply"))  # fmt: skip
def test_code_that_receives_as_much_as_there_is(reply, expected):
    """DarkGate does not receive at all without an answer to its question."""
    (base,) = trace(ASK_AND_RECEIVE, branches=4, reply=reply)
    assert [(e.basis, e.detail) for e in base.events if e.kind == "syscall"] == expected
    assert base.stop == "thread function returned"


@widths
def test_other_requests_do_not_look_at_their_input(width):
    for code, name in ((BIND, "bind"), (0x1201B, "recvfrom"), (0x12023, "sendto"), (0x12024, "select"), (0x12047, "setcontext")):
        answered, block, reply = ask(start(width), code, b"\xff" * 0x40)
        assert answered == (0, "assumed", "\\Device\\Afd", name) and block == (0, 0) and not reply.data


def test_64bit_code_of_a_32bit_program_uses_the_32bit_layout():
    """The code leaves 32-bit mode by itself and asks the kernel directly, without any DLL."""
    base = wow64(f"""
    jmp 0x33:inside
    bits 64
    inside:
    sub rsp, 0x68
    mov qword [rsp+0x28], {STATUS:#x}
    mov qword [rsp+0x30], {CONNECT:#x}
    lea rax, [rel peer]
    mov [rsp+0x38], rax
    mov qword [rsp+0x40], 28
    mov r10d, 0x44
    xor edx, edx
    xor r8d, r8d
    xor r9d, r9d
    mov eax, {{NtDeviceIoControlFile}}
    syscall
    add rsp, 0x68
    jmp far dword [rel back]
    back: dd outside
    dw 0x23
    bits 32
    outside: ret 4
    peer: dd 0, 0, 0
    db 2, 0, 1, 0xBB, 192, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 0
    """)  # fmt: skip
    (event,) = [e for e in base.events if e.kind == "syscall"]
    assert (event.origin, event.target, event.result) == ("direct", "192.0.2.7:443", "CONNECTION_REFUSED")
    assert base.stop == "thread function returned"


@widths
@pytest.mark.parametrize("reply", (None, b"a reply"))
@pytest.mark.parametrize("code", (CONNECT, SEND, RECEIVE))
def test_input_that_no_honest_program_would_pass(width, reply, code):
    top = (1 << 8 * width) - 1
    run = start(width, reply)
    for data in (
        b"", pointers(width, 0) + b"\xff" * 12, pointers(width, top) + b"\xff" * 12, pointers(width, top - 7) + b"\xff" * 12,
        pointers(width, 0x12340000) + b"\xff" * 12, pointers(width, CONTEXT + 0xFFC) + b"\xff" * 12,
    ):  # fmt: skip
        for at in (INPUT, CONTEXT + 0x1000 - len(data), 0, top - 3, 0x12340000):
            for choice in (None, *kernel.alternatives(kernel.Call("NtDeviceIoControlFile", run, [SOCKET, 0, 0, 0, STATUS, code, at, 0]))):
                (status, _, target, _), block, answered = ask(run, code, data, choice, at)
                assert (status, target) == (block[0], "?" if code == CONNECT else "\\Device\\Afd") and not answered.data
    rng, began = random.Random(width), time.monotonic()
    for _ in range(300):
        numbers = [rng.choice((0, 1, 4, 0x40, 0xA0, 0x7FFFFFFF, 0xFFFFFFFF, INPUT, LIST, DATA, CONTEXT + 0xFFC, INJECTED)) for _ in range(0x100)]
        run.write(CONTEXT, struct.pack("<256I", *numbers))
        ask(run, code, choice=rng.choice((None, "x")), at=rng.choice((INPUT, INPUT + 4, LIST, DATA)), length=rng.choice(numbers))
    assert time.monotonic() - began < 10
