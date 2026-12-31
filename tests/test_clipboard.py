"""The clipboard: nothing is known to be in it, what if somebody copied a wallet address, and what the program puts there."""
import hashlib
import struct

import pytest
from fakewin import CONTEXT
from test_core import calls, trace
from test_lookup import REAL, Program, other_answer
from test_sync import OUT, ask, number, process, start  # noqa: F401 - a fixture
from thawcore import kernel, lookup
from thawcore.nt import gui

GET, SET, SIZE = "user32.dll!GetClipboardData", "user32.dll!SetClipboardData", "GlobalSize"
TEXTS = {1: ("CF_TEXT", "latin-1"), 7: ("CF_OEMTEXT", "latin-1"), 13: ("CF_UNICODETEXT", "utf-16-le")}
EMPTY = "0x0 (cut short: the clipboard is empty)"


def give(run, kind, data, size=None):
    """What user32.dll does for SetClipboardData."""
    run.write(CONTEXT, data)
    handle = ask(run, "NtUserConvertMemHandle", CONTEXT, len(data) if size is None else size).status
    run.write(OUT, struct.pack("<II", 1, 1))
    return ask(run, "NtUserSetClipboardData", kind, handle, OUT)


def take(run, kind):
    """What user32.dll does for GetClipboardData: the text, None if there is nothing."""
    handle = ask(run, "NtUserGetClipboardData", kind, OUT).status
    if not handle:
        return None
    assert struct.unpack("<4I", run.read(OUT, 16)) == (kind, 1, 0, 0)
    asked = ask(run, "NtUserCreateLocalMemHandle", handle, 0, 0, OUT)
    size = number(run, size=4)
    assert (asked.status, ask(run, "NtUserCreateLocalMemHandle", handle, CONTEXT, size - 1, OUT).status) == (0xC0000023, 0xC0000023)
    assert ask(run, "NtUserCreateLocalMemHandle", handle, CONTEXT, size, OUT).status == 0
    return run.read(CONTEXT, size)


def test_the_address_has_a_right_checksum():
    letters, value = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", 0
    for letter in gui.ADDRESS:
        value = value * 58 + letters.index(letter)
    data = value.to_bytes(25, "big")
    assert hashlib.sha256(hashlib.sha256(data[:-4]).digest()).digest()[:4] == data[-4:] and data[0] == 0


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("kind", TEXTS)
def test_what_if_somebody_copied_an_address(kind, width):
    program, (name, encoding) = Program(width), TEXTS[kind]
    run = program.call(GET, kind | (0xBAD << 32 if width == 8 else 0))
    event = run.events[0]
    assert run.reg("rax") == 0 and (event.target, event.result, event.basis) == (name, EMPTY, "assumed")
    assert [(q.choice, q.name) for q in run.questions] == [(gui.COPIED, GET)]
    run = other_answer(program, run)
    address, text = run.reg("rax"), (gui.ADDRESS + "\0").encode(encoding)
    assert run.read(address, len(text) + 1) == text + b"\0" and not address & 0xFFF and not run.questions
    assert run.events[0].result == f"{address:#x} (cut short: {gui.ADDRESS!r})" and run.events[0].basis == "forced"
    reply = kernel.answer(kernel.Call("NtUserGetClipboardData", run, [kind] + [0] * 11))
    assert 0 < reply.status < 1 << 32 and reply.detail == repr(gui.ADDRESS)  # the kernel does not know this address, it has a handle
    again = program.call(GET, kind, world=run.world)
    assert again.reg("rax") == address and again.events[0].basis == "assumed" and not again.questions
    for module in ("kernel32.dll!", "kernelbase.dll!"):  # the heap does not know this memory, but it does know all other
        assert program.call(module + SIZE, address, world=run.world).reg("rax") == len(text)
        assert program.call(module + SIZE, CONTEXT, world=run.world).reg("rax") == REAL


def test_no_question_about_other_formats():
    run = Program().call(GET, 2)
    assert (run.events[0].target, run.events[0].result, run.questions) == ("format 0x2", EMPTY, [])


def test_what_the_program_puts_there_comes_back(process):  # noqa: F811
    run = start(process)
    changes = lambda: ask(run, "NtUserGetClipboardSequenceNumber").status  # noqa: E731
    there = lambda: [ask(run, "NtUserIsClipboardFormatAvailable", kind).status for kind in (*TEXTS, 2)]  # noqa: E731
    first = changes()
    assert take(run, 1) is None and there() == [0, 0, 0, 0] and changes() == first
    reply = give(run, 1, b"mine\0rest")
    assert (reply.status, reply.basis, reply.target, reply.detail) == (1, "assumed", "CF_TEXT", "'mine'")
    assert there() == [1, 1, 1, 0] and changes() > first
    assert [take(run, kind) for kind in TEXTS] == [b"mine\0rest", b"mine\0", b"m\0i\0n\0e\0\0\0"]
    assert not kernel.alternatives(kernel.Call("NtUserGetClipboardData", run, [13] + [0] * 11)) and take(run, 2) is None
    second = changes()
    assert ask(run, "NtUserEmptyClipboard").status == 1 and there() == [0] * 4 and changes() > second
    for name in ("NtUserIsClipboardFormatAvailable", "NtUserGetClipboardSequenceNumber"):  # somebody else is next
        before = changes()
        reply = ask(run, name, 1, choice=gui.COPIED)
        assert reply.basis == "forced" and reply.status == (1 if "Format" in name else before + 1)
        assert take(run, 1) == gui.ADDRESS.encode() + b"\0" and changes() == before + 1
        ask(run, "NtUserEmptyClipboard")
    assert [ask(run, name, CONTEXT, OUT).status for name in ("NtUserOpenClipboard", "NtUserCloseClipboard")] == [1, 1] and number(run, size=4) == 0


@pytest.mark.parametrize("kind, data, shown", (
    (13, "\uc9c0\uac11\x1b[2J\u202e\0".encode("utf-16-le"), "'\uc9c0\uac11\\x1b[2J\\u202e'"), (1, b"a" * 101 + b"\0", f"'{'a' * 100}'..., 101 characters"),
    (1, b"a" * 100, f"'{'a' * 100}'"), (13, b"\0\0", "2 bytes"), (0xC123, b"\1\2\3", "3 bytes"),
))  # fmt: skip
def test_how_a_text_is_shown(process, kind, data, shown):  # noqa: F811
    assert give(start(process), kind, data).detail == shown


def test_a_result_of_0_is_not_taken_for_success(process):  # noqa: F811
    """The result column calls it SUCCESS, so the detail has to tell."""
    run = start(process)
    zero = lambda name, *args: (lambda r: (r.status, r.detail))(ask(run, name, *args))  # noqa: E731
    assert zero("NtUserIsClipboardFormatAvailable", 13) == zero("NtUserGetClipboardData", 13, OUT) == (0, "the clipboard is empty")
    assert zero("NtUserSetClipboardData", 1, 4) == (0, "handle 0x4 is refused") and zero("NtUserAddClipboardFormatListener", 0) == (0, "refused")
    assert zero("NtUserConvertMemHandle", 1 << 40, 8) == (0, "8 bytes, not copied")
    give(run, 1, b"mine\0")
    assert zero("NtUserIsClipboardFormatAvailable", 2) == (0, "nothing in this format") and zero("NtUserIsClipboardFormatAvailable", 13) == (1, "")


def test_what_is_not_known_or_not_allowed(process):  # noqa: F811
    run = start(process)
    said = lambda name, *args: (lambda r: (r.status, r.basis))(ask(run, name, *args))  # noqa: E731
    assert said("NtUserConvertMemHandle", 1 << 40, 8) == said("NtUserConvertMemHandle", CONTEXT, (1 << 20) + 1) == (0, "unmodelled")
    assert said("NtUserCreateLocalMemHandle", 0x20020, CONTEXT, 8) == (0xC0000002, "unmodelled")  # may be one from the image
    assert said("NtUserSetClipboardData", 0, 0x20020) == said("NtUserSetClipboardData", 1, 4) == (0, "image")
    assert said("NtUserAddClipboardFormatListener", 0) == (0, "image") and said("NtUserAddClipboardFormatListener", 0x20020) == (1, "assumed")
    assert said("NtUserSetClipboardData", 2, 0x20020) == (1, "assumed")  # a picture is no memory
    reply = ask(run, "NtUserGetClipboardData", 2, OUT)
    assert (reply.status, reply.detail, run.read(OUT, 16)) == (0x20020, "not known what", struct.pack("<4I", 2, 0, 0, 0))


@pytest.mark.parametrize("width", (8, 4))
@pytest.mark.parametrize("moves", (False, True))
def test_a_text_is_seen_even_if_the_code_that_takes_it_is_missing(width, moves):
    program = Program(width, gone=True)
    program.put(CONTEXT, bytes(0xE00))
    program.put(CONTEXT + 0x100, b"mine\0")
    program.put(CONTEXT + width, (CONTEXT + 0x100).to_bytes(width, "little"))
    handle = CONTEXT + (width if moves else 0x100)  # GMEM_MOVEABLE: where the address is
    run = program.call(SET, 1, handle)
    assert run.reg("rax") == handle and run.events[0].result.endswith("is paged out; 'mine')") and run.events[0].basis == "assumed"
    run = program.call(GET, 13, world=run.world)
    assert run.read(run.reg("rax"), 10) == b"m\0i\0n\0e\0\0\0" and not run.questions
    assert program.call(SET, 1, 0).events[0].result.endswith("; not known what)")  # its owner makes it when it is asked for
    assert program.call("kernel32.dll!" + SIZE, CONTEXT).events[0].result.endswith("; size not known)")


def test_real_code_takes_a_text():
    run = Program().call(SET, 1, CONTEXT)
    assert run.reg("rax") == REAL and not run.world.clipboard.formats and lookup.host(kernel.Call(SET, run, [1, CONTEXT])) == ""


WATCHER = """
    sub rsp, 0x88
    next:
    mov r10d, 1
    lea rdx, [rsp+0x40]
    mov eax, {NtUserGetClipboardData}
    syscall
    test eax, eax
    jz pause_
    mov eax, {NtUserEmptyClipboard}
    syscall
    lea r10, [mine]
    mov edx, 5
    mov eax, {NtUserConvertMemHandle}
    syscall
    mov r10d, 1
    mov edx, eax
    lea r8, [rsp+0x40]
    mov dword [rsp+0x44], 1
    mov eax, {NtUserSetClipboardData}
    syscall
    pause_:
    mov qword [rsp+0x50], -9200000
    xor r10d, r10d
    lea rdx, [rsp+0x50]
    mov eax, {NtDelayExecution}
    syscall
    jmp next
    mine: db "mine", 0
"""


def test_a_program_that_replaces_addresses_does_so_before_the_loop_ends():
    base, branch = trace(WATCHER, branches=12)
    assert {name for name, _ in calls(base)} == {"NtUserGetClipboardData", "NtDelayExecution"} and base.stop == "loop: same call 4 times"
    assert branch.question.choice == gui.COPIED and ("NtUserSetClipboardData", "direct") in calls(branch)
    assert branch.stop == "loop: same call 4 times" and {e.detail for e in branch.events if e.name == "NtUserSetClipboardData"} == {"'mine'"}
